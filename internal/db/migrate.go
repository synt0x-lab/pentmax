package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"

	"github.com/synt0x-lab/pentmax/internal/db/migrations"
)

const (
	// versionTable records applied migrations (goose default name).
	versionTable = "goose_db_version"
	// lockTimeout bounds waiting for a concurrent migration run. A run on a
	// slow host can take more than a minute; the waiting one then finds
	// nothing left to do.
	lockTimeout = 10 * time.Minute
	// lockPoll is the longest single GET_LOCK wait. It stays well below
	// ioTimeout, the read timeout of the connection, which would otherwise
	// cut a long wait off as "invalid connection".
	lockPoll = 5 * time.Second
)

var (
	// ErrSchemaNotInitialized means no migration has ever been applied.
	ErrSchemaNotInitialized = errors.New("database schema is not initialized; run 'pentmax migrate up'")
	// ErrSchemaOutdated means migrations embedded in this binary are not
	// applied yet.
	ErrSchemaOutdated = errors.New("database schema is outdated; run 'pentmax migrate up'")
	// ErrSchemaNewer means the database contains migrations this binary does
	// not know, i.e. it was migrated by a newer Pentmax version.
	ErrSchemaNewer = errors.New("database schema is newer than this Pentmax binary; upgrade Pentmax")
)

// MigrationResult describes one applied or rolled-back migration.
type MigrationResult struct {
	Version   int64
	Name      string
	Direction string // "up" or "down"
	Duration  time.Duration
}

// MigrationStatus describes the state of one embedded migration.
type MigrationStatus struct {
	Version   int64
	Name      string
	Applied   bool
	AppliedAt time.Time // zero when not applied
}

// Migrator applies the embedded migrations. It must be used with a pool
// opened with RoleMigrate. Concurrent runs (e.g. two containers starting at
// once) are serialized with a MySQL named lock.
type Migrator struct {
	p     *goose.Provider
	pool  *sql.DB
	lock  namedLock
	store database.Store
}

// NewMigrator returns a migrator for pool; dbName scopes the lock, because
// MySQL named locks are server-wide.
func NewMigrator(pool *sql.DB, dbName string) (*Migrator, error) {
	lock := namedLock{name: "pentmax_migrate:" + dbName, timeout: lockTimeout}
	vs, err := database.NewStore(database.DialectMySQL, versionTable)
	if err != nil {
		return nil, fmt.Errorf("migration version store: %w", err)
	}
	p, err := goose.NewProvider(goose.DialectMySQL, pool, migrations.FS,
		goose.WithDisableGlobalRegistry(true),
		goose.WithTableName(versionTable),
		goose.WithSessionLocker(lock),
		goose.WithGoMigrations(migrations.GooseMigrations()...),
	)
	if err != nil {
		return nil, fmt.Errorf("loading migrations: %w", err)
	}
	return &Migrator{p: p, pool: pool, lock: lock, store: vs}, nil
}

// Up applies all pending migrations.
func (m *Migrator) Up(ctx context.Context) ([]MigrationResult, error) {
	if err := m.ensureVersionTable(ctx); err != nil {
		return nil, err
	}
	res, err := m.p.Up(ctx)
	return convertResults(res), wrapPartial(err)
}

// UpTo applies the pending migrations up to and including version. A
// restore uses it to rebuild an archive's schema before loading its rows.
func (m *Migrator) UpTo(ctx context.Context, version int64) ([]MigrationResult, error) {
	if err := m.ensureVersionTable(ctx); err != nil {
		return nil, err
	}
	res, err := m.p.UpTo(ctx, version)
	return convertResults(res), wrapPartial(err)
}

// Down rolls back the most recently applied migration.
func (m *Migrator) Down(ctx context.Context) (MigrationResult, error) {
	res, err := m.p.Down(ctx)
	if err != nil {
		return MigrationResult{}, wrapPartial(err)
	}
	return convertResult(res), nil
}

// Status lists every embedded migration and whether it is applied.
func (m *Migrator) Status(ctx context.Context) ([]MigrationStatus, error) {
	st, err := m.p.Status(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]MigrationStatus, 0, len(st))
	for _, s := range st {
		out = append(out, MigrationStatus{
			Version:   s.Source.Version,
			Name:      sourceName(s.Source),
			Applied:   s.State == goose.StateApplied,
			AppliedAt: s.AppliedAt,
		})
	}
	return out, nil
}

// Version returns the highest applied migration version (0 when none).
func (m *Migrator) Version(ctx context.Context) (int64, error) {
	return m.p.GetDBVersion(ctx)
}

// LatestVersion returns the highest migration version embedded in the
// binary.
func LatestVersion() (int64, error) {
	versions, err := embeddedVersions()
	if err != nil {
		return 0, err
	}
	return versions[len(versions)-1], nil
}

// CheckSchema verifies, read-only, that exactly the migrations embedded in
// this binary are applied. Unlike the goose provider it never creates the
// version table, so it works with the DML-only application account.
func CheckSchema(ctx context.Context, pool *sql.DB) error {
	var exists bool
	err := pool.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?)`,
		versionTable).Scan(&exists)
	if err != nil {
		return fmt.Errorf("checking schema version: %w", err)
	}
	if !exists {
		return ErrSchemaNotInitialized
	}
	store, err := database.NewStore(database.DialectMySQL, versionTable)
	if err != nil {
		return err
	}
	rows, err := store.ListMigrations(ctx, pool)
	if err != nil {
		return fmt.Errorf("checking schema version: %w", err)
	}
	var applied []int64
	for _, r := range rows {
		if r.IsApplied && r.Version > 0 {
			applied = append(applied, r.Version)
		}
	}

	embedded, err := embeddedVersions()
	if err != nil {
		return err
	}
	return compareVersions(embedded, applied)
}

// compareVersions reports pending (embedded but not applied) and unknown
// (applied but not embedded) migrations; unknown ones take precedence.
func compareVersions(embedded, applied []int64) error {
	var unknown, pending []int64
	for _, v := range applied {
		if !slices.Contains(embedded, v) {
			unknown = append(unknown, v)
		}
	}
	for _, v := range embedded {
		if !slices.Contains(applied, v) {
			pending = append(pending, v)
		}
	}
	switch {
	case len(unknown) > 0:
		return fmt.Errorf("%w (unknown versions %v)", ErrSchemaNewer, unknown)
	case len(applied) == 0:
		return ErrSchemaNotInitialized
	case len(pending) > 0:
		return fmt.Errorf("%w (pending versions %v)", ErrSchemaOutdated, pending)
	}
	return nil
}

// embeddedVersions returns the sorted versions of the embedded migrations:
// the .sql files, parsed with goose's own file-name rule, and the Go
// migrations.
func embeddedVersions() ([]int64, error) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return nil, fmt.Errorf("listing migrations: %w", err)
	}
	if len(names) == 0 {
		return nil, goose.ErrNoMigrations
	}
	out := make([]int64, 0, len(names)+len(migrations.Go))
	for _, n := range names {
		v, err := goose.NumericComponent(n)
		if err != nil {
			return nil, fmt.Errorf("migration %s: %w", n, err)
		}
		out = append(out, v)
	}
	for _, m := range migrations.Go {
		out = append(out, m.Version)
	}
	slices.Sort(out)
	return out, nil
}

// sourceName names a migration: the file name of a .sql migration, the
// declared name of a Go migration (which has no file).
func sourceName(s *goose.Source) string {
	if s == nil {
		return ""
	}
	if s.Type == goose.TypeGo || s.Path == "" {
		for _, m := range migrations.Go {
			if m.Version == s.Version {
				return m.Name + " (go)"
			}
		}
	}
	return baseName(s.Path)
}

func convertResults(res []*goose.MigrationResult) []MigrationResult {
	out := make([]MigrationResult, 0, len(res))
	for _, r := range res {
		out = append(out, convertResult(r))
	}
	return out
}

func convertResult(r *goose.MigrationResult) MigrationResult {
	if r == nil || r.Source == nil {
		return MigrationResult{}
	}
	return MigrationResult{
		Version:   r.Source.Version,
		Name:      sourceName(r.Source),
		Direction: r.Direction,
		Duration:  r.Duration,
	}
}

// wrapPartial adds the failing migration's name to a goose partial error.
func wrapPartial(err error) error {
	var pe *goose.PartialError
	if errors.As(err, &pe) && pe.Failed != nil && pe.Failed.Source != nil {
		return fmt.Errorf("migration %s failed (MySQL commits DDL implicitly; inspect the schema before retrying): %w",
			sourceName(pe.Failed.Source), pe.Err)
	}
	return err
}

// baseName strips the directory from a source path (fs.FS paths always use
// forward slashes).
func baseName(p string) string {
	return path.Base(p)
}

// ensureVersionTable creates the version table and its zero row under the
// migration lock. goose's Up and UpTo first ask whether migrations are
// pending without taking the lock, and that check creates the table if it
// is missing: as MySQL commits CREATE TABLE at once, a concurrent migrator
// could see the table before its zero row and fail with "missing zero
// version". With the table complete before goose runs, its own unlocked
// creation never starts. An empty table, left by a process killed between
// the two statements, gets its zero row here as well.
func (m *Migrator) ensureVersionTable(ctx context.Context) (retErr error) {
	conn, err := m.pool.Conn(ctx)
	if err != nil {
		return fmt.Errorf("preparing the migration version table: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, conn.Close()) }()
	if err := m.lock.SessionLock(ctx, conn); err != nil {
		return err
	}
	defer func() {
		retErr = errors.Join(retErr, m.lock.SessionUnlock(context.WithoutCancel(ctx), conn))
	}()

	ext, ok := m.store.(database.StoreExtender)
	if !ok {
		return errors.New("migration version store cannot check for its table")
	}
	exists, err := ext.TableExists(ctx, conn)
	if err != nil {
		return fmt.Errorf("checking the migration version table: %w", err)
	}
	if !exists {
		if err := m.store.CreateVersionTable(ctx, conn); err != nil {
			return fmt.Errorf("creating the migration version table: %w", err)
		}
	} else {
		rows, err := m.store.ListMigrations(ctx, conn)
		if err != nil {
			return fmt.Errorf("reading the migration version table: %w", err)
		}
		if len(rows) > 0 {
			return nil
		}
	}
	if err := m.store.Insert(ctx, conn, database.InsertRequest{Version: 0}); err != nil {
		return fmt.Errorf("recording the zero migration version: %w", err)
	}
	return nil
}

// namedLock implements goose's SessionLocker with MySQL GET_LOCK. The lock
// is bound to the connection, so it is released automatically if the
// process dies.
type namedLock struct {
	name    string
	timeout time.Duration
}

// SessionLock waits for the lock in slices of at most lockPoll, so that no
// single statement waits as long as the connection's read timeout, until the
// lock is acquired, l.timeout has passed or ctx ends.
func (l namedLock) SessionLock(ctx context.Context, conn *sql.Conn) error {
	deadline := time.Now().Add(l.timeout)
	for {
		wait := min(lockPoll, time.Until(deadline))
		var got sql.NullInt64
		if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, ?)", l.name, max(1, int(wait.Seconds()))).Scan(&got); err != nil {
			return fmt.Errorf("acquiring migration lock: %w", err)
		}
		switch {
		case !got.Valid:
			return fmt.Errorf("acquiring migration lock %q: the server returned NULL", l.name)
		case got.Int64 == 1:
			return nil
		case !time.Now().Before(deadline):
			return fmt.Errorf("another migration is running: lock %q not acquired within %s", l.name, l.timeout)
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("acquiring migration lock: %w", err)
		}
	}
}

func (l namedLock) SessionUnlock(ctx context.Context, conn *sql.Conn) error {
	var released sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT RELEASE_LOCK(?)", l.name).Scan(&released); err != nil {
		return fmt.Errorf("releasing migration lock: %w", err)
	}
	if !released.Valid || released.Int64 != 1 {
		return fmt.Errorf("migration lock %q was not held by this session", l.name)
	}
	return nil
}
