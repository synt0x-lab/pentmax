package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

// KeyRing is the part of a key ring a restore needs: whether it holds a
// key.
type KeyRing interface {
	Has(kid string) bool
}

// RestoreOptions are the dependencies of Restore.
type RestoreOptions struct {
	// DB is a pool of the migration account (DDL and DML on the schema);
	// DBName names the schema for the migration lock.
	DB     *sql.DB
	DBName string
	// Files and Templates receive the blobs; both must be empty.
	Files, Templates storage.Backend
	// Identities decrypt the archive.
	Identities []age.Identity
	// AuditKeys check the archive's MAC and the restored audit chain, and
	// sign the backup.restore event.
	AuditKeys *audit.Keyring
	// Rings are the storage, MFA and vault key rings (RingStorage, RingMFA,
	// RingVault); every key the archive's rows need must be in them.
	Rings map[string]KeyRing
	// Open opens the archive; it is called twice (verify, then load).
	Open func() (io.ReadCloser, error)
	Log  *slog.Logger
	// Progress, if set, receives one line per step.
	Progress func(string)
}

// RestoreResult describes a finished restore.
type RestoreResult struct {
	Summary Summary
	// FromVersion is the archive's schema version, ToVersion the schema
	// version after the remaining migrations.
	FromVersion, ToVersion int64
	Rows                   int64
	// AuditEvents is the number of audit events verified after the load
	// (before the backup.restore event).
	AuditEvents uint64
	Duration    time.Duration
}

// ErrNotEmpty means the target database or a store already holds data.
var ErrNotEmpty = errors.New("the restore target is not empty")

// maxPlaceholders is MySQL's limit of placeholders in one statement.
const maxPlaceholders = 65535

// insertBatchBytes bounds the parameters of one multi-row INSERT, well
// below MySQL's default max_allowed_packet (64 MiB).
const insertBatchBytes = 8 << 20

// Restore restores an archive into an empty schema and empty stores. It
// verifies the whole archive first (pass one) and refuses before writing
// anything when the archive is not authentic, needs keys the configuration
// lacks, is newer than this binary or the target holds data. Then it
// migrates the schema to the archive's version, loads the rows and blobs
// (pass two, every member compared with pass one), checks counts and
// foreign keys, applies the remaining migrations, verifies the audit chain
// and records backup.restore.
//
// A failure after the first write leaves the target partly written; it
// must be emptied before another attempt (the error says so).
func Restore(ctx context.Context, o RestoreOptions) (RestoreResult, error) {
	start := time.Now()
	progress := o.Progress
	if progress == nil {
		progress = func(string) {}
	}
	if o.DB == nil || o.Files == nil || o.Templates == nil || o.AuditKeys == nil || o.Open == nil || o.Log == nil {
		return RestoreResult{}, errors.New("backup: Restore needs a database, both stores, the audit keys, Open and a logger")
	}

	progress("verifying the archive")
	sum, digests, err := verifyFile(ctx, o)
	if err != nil {
		return RestoreResult{}, err
	}
	m := &sum.Manifest
	res := RestoreResult{Summary: sum, FromVersion: m.SchemaVersion}

	progress("checking the target")
	if err := checkTarget(ctx, o, m); err != nil {
		return RestoreResult{}, err
	}

	// From here on the target is written to.
	fail := func(err error) (RestoreResult, error) {
		return RestoreResult{}, fmt.Errorf("%w; the database and the stores are partly written: drop and re-create the schema and empty the stores before trying again", err)
	}
	migrator, err := db.NewMigrator(o.DB, o.DBName)
	if err != nil {
		return RestoreResult{}, err
	}
	progress(fmt.Sprintf("migrating an empty schema to version %d", m.SchemaVersion))
	if _, err := migrator.UpTo(ctx, m.SchemaVersion); err != nil {
		return fail(fmt.Errorf("migrating to version %d: %w", m.SchemaVersion, err))
	}
	if v, err := migrator.Version(ctx); err != nil || v != m.SchemaVersion {
		return fail(fmt.Errorf("the schema is at version %d after migrating, not %d (%w)", v, m.SchemaVersion, err))
	}
	if err := compareSchema(ctx, o.DB, m); err != nil {
		return fail(err)
	}

	progress("loading rows and blobs")
	rows, err := load(ctx, o, digests)
	if err != nil {
		return fail(err)
	}
	res.Rows = rows

	progress("applying the remaining migrations")
	if _, err := migrator.Up(ctx); err != nil {
		return fail(fmt.Errorf("migrating to the current version: %w", err))
	}
	if res.ToVersion, err = migrator.Version(ctx); err != nil {
		return fail(err)
	}

	progress("verifying the audit chain")
	vr, err := audit.Verify(ctx, o.DB, o.AuditKeys, nil)
	if err != nil {
		return fail(fmt.Errorf("the restored audit chain does not verify: %w", err))
	}
	res.AuditEvents = vr.Events

	rec := audit.New(audit.Options{DB: o.DB, Keys: o.AuditKeys, Log: o.Log})
	err = rec.Atomic(ctx, func(_ *sql.Tx, record func(audit.Event)) error {
		record(audit.Actor{Source: audit.SourceCLI}.Event(audit.ActionBackupRestore, audit.OutcomeSuccess, id.ID{}, map[string]string{
			"snapshot_at": m.SnapshotAt.UTC().Format(time.RFC3339Nano), "chain": sum.End.Chain,
			"instance_id": m.InstanceID, "archive_sha256": sum.Digest,
			"from_version": strconv.FormatInt(res.FromVersion, 10), "to_version": strconv.FormatInt(res.ToVersion, 10),
			"rows": strconv.FormatInt(res.Rows, 10), "files": strconv.Itoa(sum.End.Files),
			"missing_files": strconv.Itoa(len(sum.End.Missing)),
		}))
		return nil
	})
	if err != nil {
		return fail(fmt.Errorf("recording the restore: %w", err))
	}
	res.Duration = time.Since(start)
	return res, nil
}

func verifyFile(ctx context.Context, o RestoreOptions) (Summary, []memberDigest, error) {
	rc, err := o.Open()
	if err != nil {
		return Summary{}, nil, err
	}
	defer func() { _ = rc.Close() }()
	return verify(ctx, rc, o.Identities, o.AuditKeys)
}

// checkTarget refuses an archive this binary cannot restore, missing keys
// and a target that holds data.
func checkTarget(ctx context.Context, o RestoreOptions, m *Manifest) error {
	latest, err := db.LatestVersion()
	if err != nil {
		return err
	}
	if m.SchemaVersion > latest {
		return fmt.Errorf("the archive has schema version %d, newer than this binary's %d: restore it with a newer Pentmax", m.SchemaVersion, latest)
	}
	var missing []string
	for _, ring := range []string{RingAudit, RingStorage, RingMFA, RingVault} {
		kr := o.Rings[ring]
		if ring == RingAudit {
			kr = o.AuditKeys
		}
		for _, kid := range m.KeyIDs[ring] {
			if kr == nil || !kr.Has(kid) {
				missing = append(missing, ring+" "+kid)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the archive's data needs keys the configuration lacks (%s): add them to the key files first", strings.Join(missing, ", "))
	}

	var n int
	if err := o.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()`).Scan(&n); err != nil {
		return fmt.Errorf("inspecting the target schema: %w", err)
	}
	if n > 0 {
		return fmt.Errorf("%w: the schema has %d tables; restore into an empty schema (no 'pentmax migrate up' and no server start before the restore)", ErrNotEmpty, n)
	}
	for name, st := range map[string]storage.Backend{"file storage": o.Files, "report template store": o.Templates} {
		found := false
		err := st.List(ctx, time.Time{}, func(storage.Object) error {
			found = true
			return errStop
		})
		if err != nil && !errors.Is(err, errStop) {
			return fmt.Errorf("inspecting the %s: %w", name, err)
		}
		if found {
			return fmt.Errorf("%w: the %s already holds blobs", ErrNotEmpty, name)
		}
	}
	return nil
}

var errStop = errors.New("stop")

// compareSchema checks that the migrated target has every table of the
// archive with the same columns in the same order.
func compareSchema(ctx context.Context, q *sql.DB, m *Manifest) error {
	for _, t := range m.Tables {
		cols, err := listColumns(ctx, q, t.Name)
		if err != nil {
			return err
		}
		if !slices.Equal(cols, t.Columns) {
			return fmt.Errorf("table %s differs between the archive and the schema at version %d", t.Name, m.SchemaVersion)
		}
	}
	return nil
}

// load inserts the rows and stores the blobs (pass two), then checks the
// counts and the foreign keys.
func load(ctx context.Context, o RestoreOptions, digests []memberDigest) (int64, error) {
	conn, err := o.DB.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	// Rows arrive table by table, not in dependency order; the snapshot was
	// consistent, and checkForeignKeys proves it before the end.
	if _, err := conn.ExecContext(ctx, "SET SESSION foreign_key_checks = 0"); err != nil {
		return 0, err
	}
	defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), "SET SESSION foreign_key_checks = 1") }()

	rc, err := o.Open()
	if err != nil {
		return 0, err
	}
	defer func() { _ = rc.Close() }()
	var total int64
	h := handler{
		rows: func(t *Table, rows [][]Value) error {
			total += int64(len(rows))
			return insertRows(ctx, conn, t, rows)
		},
		blob: func(prefix, key string, size int64, r io.Reader) error {
			st := o.Files
			if prefix == prefixTemplates {
				st = o.Templates
			}
			return st.Put(ctx, key, r, size)
		},
	}
	m, e, _, err := readArchive(ctx, rc, o.Identities, o.AuditKeys, digests, h)
	if err != nil {
		var ce *ChangedError
		if errors.As(err, &ce) && ce.Blob {
			st := o.Files
			if ce.Prefix == prefixTemplates {
				st = o.Templates
			}
			_ = st.Delete(context.WithoutCancel(ctx), ce.Key)
		}
		return 0, err
	}
	for i, t := range m.Tables {
		var n int64
		// The name passed checkManifest's pattern; quote checks it again.
		query := "SELECT COUNT(*) FROM " + quote(t.Name)
		if err := conn.QueryRowContext(ctx, query).Scan(&n); err != nil {
			return 0, err
		}
		if n != e.Tables[i].Rows {
			return 0, fmt.Errorf("table %s has %d rows after the load, the archive %d", t.Name, n, e.Tables[i].Rows)
		}
	}
	if err := checkForeignKeys(ctx, conn); err != nil {
		return 0, err
	}
	return total, nil
}

// insertRows inserts one chunk in one transaction, in multi-row INSERTs.
// Seeded tables replace the row their migration inserted.
func insertRows(ctx context.Context, conn *sql.Conn, t *Table, rows [][]Value) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	cols := len(t.Columns)
	maxRows := maxPlaceholders / cols
	for len(rows) > 0 {
		n, size := 0, 0
		for n < len(rows) && n < maxRows && (n == 0 || size < insertBatchBytes) {
			for _, v := range rows[n] {
				size += valueSize(v)
			}
			n++
		}
		query := insertStatement(t, n)
		args := make([]any, 0, n*cols)
		for _, row := range rows[:n] {
			args = append(args, row...)
		}
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("inserting into %s: %w", t.Name, err)
		}
		rows = rows[n:]
	}
	return tx.Commit()
}

func valueSize(v Value) int {
	switch x := v.(type) {
	case []byte:
		return len(x)
	case string:
		return len(x)
	}
	return 8
}

// insertStatement builds INSERT INTO t (cols) VALUES (?,…),… for n rows; a
// seeded table gets an upsert.
func insertStatement(t *Table, n int) string {
	var b strings.Builder
	b.WriteString("INSERT INTO ")
	b.WriteString(quote(t.Name))
	b.WriteString(" (")
	b.WriteString(selectList(t.Columns))
	b.WriteString(") VALUES ")
	tuple := "(" + strings.TrimSuffix(strings.Repeat("?, ", len(t.Columns)), ", ") + ")"
	for i := range n {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(tuple)
	}
	if t.Seeded {
		b.WriteString(" AS new ON DUPLICATE KEY UPDATE ")
		for i, c := range t.Columns {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(quote(c.Name) + " = new." + quote(c.Name))
		}
	}
	return b.String()
}

// foreignKey is one column of a foreign key constraint.
type foreignKey struct {
	name, table, column, refTable, refColumn string
}

// checkForeignKeys proves, with the checks off during the load, that every
// foreign key value has its referenced row.
func checkForeignKeys(ctx context.Context, conn *sql.Conn) error {
	fks, err := listForeignKeys(ctx, conn)
	if err != nil {
		return fmt.Errorf("listing foreign keys: %w", err)
	}
	for _, fk := range fks {
		if _, ok := tables[fk[0].table]; ok && tables[fk[0].table] == excluded {
			continue // excluded tables are empty
		}
		var notNull, join []string
		for _, k := range fk {
			notNull = append(notNull, "c."+quote(k.column)+" IS NOT NULL")
			join = append(join, "p."+quote(k.refColumn)+" = c."+quote(k.column))
		}
		query := "SELECT EXISTS (SELECT 1 FROM " + quote(fk[0].table) + " c LEFT JOIN " + quote(fk[0].refTable) + " p ON " +
			strings.Join(join, " AND ") + " WHERE " + strings.Join(notNull, " AND ") + " AND p." + quote(fk[0].refColumn) + " IS NULL)"
		var broken bool
		if err := conn.QueryRowContext(ctx, query).Scan(&broken); err != nil {
			return fmt.Errorf("checking foreign key %s: %w", fk[0].name, err)
		}
		if broken {
			return fmt.Errorf("foreign key %s of table %s refers to missing rows", fk[0].name, fk[0].table)
		}
	}
	return nil
}

// listForeignKeys returns the foreign keys of the schema, the columns of
// each in order.
func listForeignKeys(ctx context.Context, conn *sql.Conn) ([][]foreignKey, error) {
	rows, err := conn.QueryContext(ctx, `SELECT CONSTRAINT_NAME, TABLE_NAME, COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME
FROM information_schema.KEY_COLUMN_USAGE
WHERE TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL
ORDER BY TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var fks [][]foreignKey
	for rows.Next() {
		var k foreignKey
		if err := rows.Scan(&k.name, &k.table, &k.column, &k.refTable, &k.refColumn); err != nil {
			return nil, err
		}
		if n := len(fks); n > 0 && fks[n-1][0].name == k.name && fks[n-1][0].table == k.table {
			fks[n-1] = append(fks[n-1], k)
		} else {
			fks = append(fks, []foreignKey{k})
		}
	}
	return fks, rows.Err()
}
