//go:build integration

package db_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/pressly/goose/v3/database"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

// MySQL error numbers for missing privileges.
const (
	errDBAccessDenied       = 1044 // ER_DBACCESS_DENIED_ERROR
	errTableAccessDenied    = 1142 // ER_TABLEACCESS_DENIED_ERROR
	errSpecificAccessDenied = 1227 // ER_SPECIFIC_ACCESS_DENIED_ERROR
	// ER_BINLOG_CREATE_ROUTINE_NEED_SUPER: with binary logging enabled (the
	// MySQL 8.4 default) trigger/routine creation is refused before the
	// privilege check. Also affects the migration user.
	errBinlogNeedSuper     = 1419
	errDataTooLong         = 1406 // ER_DATA_TOO_LONG
	errTruncatedWrongValue = 1292 // ER_TRUNCATED_WRONG_VALUE
)

func open(t *testing.T, cfg config.Database, role db.Role) *sql.DB {
	t.Helper()
	pool, err := db.Open(t.Context(), cfg, role, nil)
	if err != nil {
		t.Fatalf("Open(%s): %v", role, err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	return pool
}

func migrateUp(t *testing.T, cfg config.Database) *db.Migrator {
	t.Helper()
	m, err := db.NewMigrator(open(t, cfg, db.RoleMigrate), cfg.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	return m
}

func mysqlErrNumber(err error) uint16 {
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return me.Number
	}
	return 0
}

// TestAppUserCannotRunDDL covers the acceptance criterion "App user
// cannot run DDL".
func TestAppUserCannotRunDDL(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	migrateUp(t, cfg)
	app := open(t, cfg, db.RoleApp)

	statements := []string{
		"CREATE TABLE evil (id INT PRIMARY KEY)",
		"CREATE TEMPORARY TABLE evil (id INT)",
		"ALTER TABLE instance ADD COLUMN evil INT",
		"DROP TABLE instance",
		"TRUNCATE TABLE instance",
		"CREATE INDEX ix_evil ON instance (created_at)",
		"CREATE VIEW evil AS SELECT 1",
		"CREATE TRIGGER evil BEFORE INSERT ON instance FOR EACH ROW SET NEW.singleton = 1",
		"CREATE PROCEDURE evil() SELECT 1",
		"RENAME TABLE instance TO evil",
		"DROP DATABASE `" + cfg.Name + "`",
		"CREATE DATABASE evil",
		"CREATE USER 'evil'@'%' IDENTIFIED BY 'Zq8#vLp2Wm5!xR7t'",
		"GRANT ALL ON `" + cfg.Name + "`.* TO '" + cfg.AppUser + "'@'%'",
		"SELECT * FROM mysql.user",
		"SET GLOBAL sql_mode = ''",
	}
	for _, stmt := range statements {
		_, err := app.ExecContext(t.Context(), stmt)
		switch mysqlErrNumber(err) {
		case errDBAccessDenied, errTableAccessDenied, errSpecificAccessDenied, errBinlogNeedSuper:
		default:
			t.Errorf("app user: %q: got %v, want an access-denied error", stmt, err)
		}
	}
}

func TestAppUserCanReadAndWriteData(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	migrateUp(t, cfg)
	q := store.New(open(t, cfg, db.RoleApp))

	first, err := db.EnsureInstance(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.EnsureInstance(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID.IsZero() || first.ID != second.ID {
		t.Errorf("EnsureInstance not stable: %s then %s", first.ID, second.ID)
	}
	if first.CreatedAt.Location().String() != "UTC" || first.CreatedAt.IsZero() {
		t.Errorf("created_at = %v, want a UTC timestamp", first.CreatedAt)
	}
}

func TestEnsureInstanceConcurrent(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	migrateUp(t, cfg)
	q := store.New(open(t, cfg, db.RoleApp))

	const n = 8
	ids := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			inst, err := db.EnsureInstance(t.Context(), q)
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = inst.ID.String()
		})
	}
	wg.Wait()
	for _, v := range ids[1:] {
		if v != ids[0] {
			t.Fatalf("concurrent EnsureInstance returned different identities: %v", ids)
		}
	}
}

func TestMigrateUserHasNoAdministrativeRights(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	mig := open(t, cfg, db.RoleMigrate)
	for _, stmt := range []string{
		"CREATE DATABASE evil",
		"CREATE USER 'evil'@'%' IDENTIFIED BY 'Zq8#vLp2Wm5!xR7t'",
		"GRANT SELECT ON `" + cfg.Name + "`.* TO '" + cfg.AppUser + "'@'%'",
		"SELECT * FROM mysql.user",
		"SET GLOBAL sql_mode = ''",
	} {
		_, err := mig.ExecContext(t.Context(), stmt)
		switch mysqlErrNumber(err) {
		case errDBAccessDenied, errTableAccessDenied, errSpecificAccessDenied:
		default:
			t.Errorf("migrate user: %q: got %v, want an access-denied error", stmt, err)
		}
	}
}

// schemaSnapshot describes all tables, columns and indexes of the schema.
func schemaSnapshot(t *testing.T, pool *sql.DB) []string {
	t.Helper()
	rows, err := pool.QueryContext(t.Context(), `
		SELECT CONCAT_WS(' ', 'column', c.TABLE_NAME, c.COLUMN_NAME, c.COLUMN_TYPE, c.IS_NULLABLE,
		                 COALESCE(c.COLUMN_DEFAULT, 'NULL'), COALESCE(c.COLLATION_NAME, '-'))
		FROM information_schema.COLUMNS c WHERE c.TABLE_SCHEMA = DATABASE() AND c.TABLE_NAME <> 'goose_db_version'
		UNION ALL
		SELECT CONCAT_WS(' ', 'index', s.TABLE_NAME, s.INDEX_NAME, s.SEQ_IN_INDEX, s.COLUMN_NAME, s.NON_UNIQUE)
		FROM information_schema.STATISTICS s WHERE s.TABLE_SCHEMA = DATABASE() AND s.TABLE_NAME <> 'goose_db_version'
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func tables(t *testing.T, pool *sql.DB) []string {
	t.Helper()
	rows, err := pool.QueryContext(t.Context(),
		`SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestMigrationRoundTrip covers the acceptance criterion "migration
// up/down round-trip tested": up → down to zero → up yields an identical
// schema.
func TestMigrationRoundTrip(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	pool := open(t, cfg, db.RoleMigrate)
	m, err := db.NewMigrator(pool, cfg.Name)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("first up: %v", err)
	}
	latest, err := db.LatestVersion()
	if err != nil {
		t.Fatal(err)
	}
	if v, err := m.Version(ctx); err != nil || v != latest {
		t.Fatalf("version after up = %d, %v; want %d", v, err, latest)
	}
	before := schemaSnapshot(t, pool)
	if len(before) == 0 {
		t.Fatal("schema empty after migrate up")
	}

	for v := latest; v > 0; v-- {
		res, err := m.Down(ctx)
		if err != nil {
			t.Fatalf("down from %d: %v", v, err)
		}
		if res.Version != v || res.Direction != "down" {
			t.Errorf("down result = %+v, want version %d", res, v)
		}
	}
	if got := tables(t, pool); !reflect.DeepEqual(got, []string{"goose_db_version"}) {
		t.Errorf("tables after full down = %v, want only goose_db_version", got)
	}
	if _, err := m.Down(ctx); err == nil {
		t.Error("down below version 0 succeeded")
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("second up: %v", err)
	}
	if after := schemaSnapshot(t, pool); !reflect.DeepEqual(before, after) {
		t.Errorf("schema differs after round trip:\nbefore: %v\nafter:  %v", before, after)
	}

	st, err := m.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range st {
		if !s.Applied || s.AppliedAt.IsZero() {
			t.Errorf("status %+v, want applied", s)
		}
	}
}

// TestUpCompletesAnEmptyVersionTable covers the state another migrator
// leaves for a moment while it creates the version table: the table exists
// (MySQL commits CREATE TABLE at once) but its zero row does not yet. A
// process killed in that moment leaves the same state for good. Up must
// complete the table instead of failing with "missing zero version".
func TestUpCompletesAnEmptyVersionTable(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	pool := open(t, cfg, db.RoleMigrate)
	vs, err := database.NewStore(database.DialectMySQL, "goose_db_version")
	if err != nil {
		t.Fatal(err)
	}
	if err := vs.CreateVersionTable(t.Context(), pool); err != nil {
		t.Fatal(err)
	}

	m := migrateUp(t, cfg)
	if err := db.CheckSchema(t.Context(), open(t, cfg, db.RoleApp)); err != nil {
		t.Errorf("CheckSchema: %v", err)
	}
	var zero int
	if err := pool.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM goose_db_version WHERE version_id = 0").Scan(&zero); err != nil {
		t.Fatal(err)
	}
	if zero != 1 {
		t.Errorf("zero version rows = %d, want 1", zero)
	}
	if _, err := m.Up(t.Context()); err != nil {
		t.Errorf("second up: %v", err)
	}
}

func TestConcurrentMigrationsAreSerialized(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	const n = 4
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			pool, err := db.Open(t.Context(), cfg, db.RoleMigrate, nil)
			if err != nil {
				errs[i] = err
				return
			}
			defer func() { _ = pool.Close() }()
			m, err := db.NewMigrator(pool, cfg.Name)
			if err != nil {
				errs[i] = err
				return
			}
			_, errs[i] = m.Up(t.Context())
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("migrator %d: %v", i, err)
		}
	}
	if err := db.CheckSchema(t.Context(), open(t, cfg, db.RoleApp)); err != nil {
		t.Errorf("CheckSchema after concurrent up: %v", err)
	}
}

func TestAllTablesUseUTF8MB4(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	migrateUp(t, cfg)
	pool := open(t, cfg, db.RoleApp)

	var bad []string
	rows, err := pool.QueryContext(t.Context(), `
		SELECT CONCAT('table ', TABLE_NAME, ': ', COALESCE(TABLE_COLLATION, 'NULL'))
		FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_COLLATION <> ?
		UNION ALL
		SELECT CONCAT('column ', TABLE_NAME, '.', COLUMN_NAME, ': ', CHARACTER_SET_NAME)
		FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND CHARACTER_SET_NAME IS NOT NULL AND CHARACTER_SET_NAME <> ?`,
		db.Collation, db.Charset)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		bad = append(bad, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// goose creates its version table without explicit options; it must
	// inherit the schema default as well.
	if len(bad) > 0 {
		t.Errorf("objects not using %s/%s: %v", db.Charset, db.Collation, bad)
	}
	if got := tables(t, pool); len(got) < 2 {
		t.Errorf("expected migrated tables, got %v", got)
	}
}

func TestSessionIsStrictUTF8AndUTC(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	pool := open(t, cfg, db.RoleMigrate)
	ctx := t.Context()

	var mode, tz, cs string
	if err := pool.QueryRowContext(ctx, "SELECT @@SESSION.sql_mode, @@SESSION.time_zone, @@character_set_connection").
		Scan(&mode, &tz, &cs); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mode, "STRICT_ALL_TABLES") || tz != "+00:00" || cs != "utf8mb4" {
		t.Errorf("session = %q / %q / %q", mode, tz, cs)
	}

	// Behavioural check: strict mode turns truncation and invalid dates into
	// errors instead of warnings.
	if _, err := pool.ExecContext(ctx,
		"CREATE TABLE strict_probe (v VARCHAR(3) NOT NULL, d DATE NULL) ENGINE = InnoDB"); err != nil {
		t.Fatal(err)
	}
	_, err := pool.ExecContext(ctx, "INSERT INTO strict_probe (v) VALUES (?)", "abcd")
	if mysqlErrNumber(err) != errDataTooLong {
		t.Errorf("over-long insert: got %v, want error %d", err, errDataTooLong)
	}
	_, err = pool.ExecContext(ctx, "INSERT INTO strict_probe (v, d) VALUES ('ok', ?)", "2026-02-30")
	if mysqlErrNumber(err) != errTruncatedWrongValue {
		t.Errorf("invalid date: got %v, want error %d", err, errTruncatedWrongValue)
	}

	// 4-byte UTF-8 (emoji, rare CJK) round-trips unchanged.
	const text = "🔒𝒳"
	if _, err := pool.ExecContext(ctx, "INSERT INTO strict_probe (v) VALUES (?)", text); err != nil {
		t.Fatalf("utf8mb4 insert: %v", err)
	}
	var got string
	if err := pool.QueryRowContext(ctx, "SELECT v FROM strict_probe WHERE v = ?", text).Scan(&got); err != nil || got != text {
		t.Errorf("utf8mb4 round trip = %q, %v", got, err)
	}
}

func TestOpenRejectsNonUTF8MB4Schema(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	root := mysqlServer.Root(t)
	if _, err := root.ExecContext(t.Context(),
		"ALTER DATABASE `"+cfg.Name+"` CHARACTER SET latin1 COLLATE latin1_swedish_ci"); err != nil {
		t.Fatal(err)
	}
	_, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err == nil || !strings.Contains(err.Error(), "schema default is latin1") {
		t.Errorf("Open() = %v, want schema charset error", err)
	}
}

func TestOpenRejectsWrongPassword(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	wrong, err := dbtest.Secret()
	if err != nil {
		t.Fatal(err)
	}
	cfg.AppPassword = config.NewSecret(wrong)
	_, err = db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err == nil {
		t.Fatal("Open() succeeded with a wrong password")
	}
	if strings.Contains(err.Error(), wrong) {
		t.Errorf("error leaks the password: %v", err)
	}
}

// TestTLSVerifyRejectsUntrustedServer: MySQL 8.4 serves an auto-generated
// self-signed certificate. In verify mode the connection must fail, both
// against the system roots and against its own CA (the auto-generated
// server certificate does not name the host).
func TestTLSVerifyRejectsUntrustedServer(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	cfg.TLS = config.DatabaseTLSVerify

	if _, err := db.Open(t.Context(), cfg, db.RoleApp, nil); err == nil ||
		!strings.Contains(err.Error(), "certificate") {
		t.Errorf("Open() with system roots = %v, want certificate verification error", err)
	}

	ca, err := mysqlServer.CopyFromContainer(t.Context(), "/var/lib/mysql/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLSCAFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(cfg.TLSCAFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Open(t.Context(), cfg, db.RoleApp, nil); err == nil ||
		!strings.Contains(err.Error(), "certificate") {
		t.Errorf("Open() with server CA = %v, want host name verification error", err)
	}
}

func TestCheckSchema(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	app := open(t, cfg, db.RoleApp)
	ctx := t.Context()

	if err := db.CheckSchema(ctx, app); !errors.Is(err, db.ErrSchemaNotInitialized) {
		t.Errorf("fresh schema: %v, want ErrSchemaNotInitialized", err)
	}

	m := migrateUp(t, cfg)
	if err := db.CheckSchema(ctx, app); err != nil {
		t.Errorf("migrated schema: %v, want nil", err)
	}

	if _, err := m.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckSchema(ctx, app); !errors.Is(err, db.ErrSchemaNotInitialized) && !errors.Is(err, db.ErrSchemaOutdated) {
		t.Errorf("rolled-back schema: %v, want not initialized/outdated", err)
	}
	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}

	// Simulate a database migrated by a newer Pentmax version.
	mig := open(t, cfg, db.RoleMigrate)
	if _, err := mig.ExecContext(ctx,
		"INSERT INTO goose_db_version (version_id, is_applied) VALUES (99999, TRUE)"); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckSchema(ctx, app); !errors.Is(err, db.ErrSchemaNewer) {
		t.Errorf("newer schema: %v, want ErrSchemaNewer", err)
	}
}

func TestPingCheck(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	pool, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := db.PingCheck(pool, 2*time.Second)
	if err := check(t.Context()); err != nil {
		t.Errorf("PingCheck on open pool: %v", err)
	}
	_ = pool.Close()
	if err := check(context.Background()); err == nil {
		t.Error("PingCheck on closed pool succeeded")
	}
}
