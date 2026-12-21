// Package db opens and verifies MySQL connection pools and runs schema
// migrations.
//
// Every connection is opened with a fixed, verified session: strict SQL
// mode, utf8mb4, UTC. Queries are written as SQL in queries/ and compiled to
// type-safe, parameterized Go code in the store package by sqlc; string-built
// SQL is not used.
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/config"
)

// Role selects which database account a pool uses.
type Role int

const (
	// RoleApp is the DML-only application account used by `serve`.
	RoleApp Role = iota + 1
	// RoleMigrate is the DDL account used only by `migrate`.
	RoleMigrate
)

// String implements fmt.Stringer.
func (r Role) String() string {
	switch r {
	case RoleApp:
		return "app"
	case RoleMigrate:
		return "migrate"
	default:
		return "role(" + strconv.Itoa(int(r)) + ")"
	}
}

const (
	// Charset is enforced on every connection and expected as the schema
	// default.
	Charset = "utf8mb4"
	// Collation is enforced like Charset. utf8mb4_0900_ai_ci is the MySQL 8
	// default (accent- and case-insensitive comparisons, Unicode 9.0 order).
	Collation = "utf8mb4_0900_ai_ci"

	// SQLMode is set on every connection. STRICT_ALL_TABLES turns silent
	// truncation and invalid values into errors for every storage engine.
	SQLMode = "STRICT_ALL_TABLES,ONLY_FULL_GROUP_BY,NO_ZERO_IN_DATE,NO_ZERO_DATE," +
		"ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"

	// TimeZone is the session time zone; all timestamps are UTC.
	TimeZone = "+00:00"

	// Isolation is the session transaction isolation level.
	// READ COMMITTED takes no gap locks, so transactions that delete and
	// insert rows of the same index (revoke sessions, create a session) do
	// not deadlock with concurrent inserts. Correctness relies on explicit
	// row locks (SELECT … FOR UPDATE) and conditional updates, never on
	// repeatable reads.
	Isolation = "READ-COMMITTED"

	// minServerMajor/minServerMinor: MySQL 8.4 LTS is the supported
	// baseline. MariaDB is not supported.
	minServerMajor = 8
	minServerMinor = 4

	// ioTimeout bounds a single network read or write on a connection, so a
	// stalled server cannot hang a request forever. Long-running statements
	// are bounded by contexts instead.
	ioTimeout = 60 * time.Second
	// connMaxIdleTime closes connections idle for longer than this.
	connMaxIdleTime = 5 * time.Minute
)

// Open returns a verified connection pool for role. It pings the server,
// then checks the server version and the effective session settings and
// fails if any of them deviates from what Pentmax requires. The password is
// passed to the driver directly; no DSN string containing it is built.
func Open(ctx context.Context, cfg config.Database, role Role, log *slog.Logger) (*sql.DB, error) {
	mc, err := driverConfig(cfg, role, log)
	if err != nil {
		return nil, err
	}
	connector, err := mysql.NewConnector(mc)
	if err != nil {
		return nil, fmt.Errorf("database connector: %w", err)
	}

	pool := sql.OpenDB(connector)
	pool.SetMaxOpenConns(cfg.MaxOpenConns)
	pool.SetMaxIdleConns(cfg.MaxIdleConns)
	pool.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	pool.SetConnMaxIdleTime(connMaxIdleTime)

	pingCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()
	if err := pool.PingContext(pingCtx); err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf("connecting to %s as %s user %q: %w", mc.Addr, role, mc.User, err)
	}
	if err := verifySession(pingCtx, pool); err != nil {
		_ = pool.Close()
		return nil, err
	}
	return pool, nil
}

// PingCheck returns a readiness check that pings the pool within timeout.
func PingCheck(pool *sql.DB, timeout time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return pool.PingContext(ctx)
	}
}

// driverConfig builds the driver configuration for role.
func driverConfig(cfg config.Database, role Role, log *slog.Logger) (*mysql.Config, error) {
	mc := mysql.NewConfig()

	switch role {
	case RoleApp:
		mc.User, mc.Passwd = cfg.AppUser, cfg.AppPassword.Reveal()
	case RoleMigrate:
		mc.User, mc.Passwd = cfg.MigrateUser, cfg.MigratePassword.Reveal()
	default:
		return nil, fmt.Errorf("unknown database role %s", role)
	}
	if mc.Passwd == "" {
		return nil, fmt.Errorf("no password configured for the %s database user", role)
	}

	mc.Net = "tcp"
	mc.Addr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	mc.DBName = cfg.Name
	mc.Timeout = cfg.ConnectTimeout
	mc.ReadTimeout = ioTimeout
	mc.WriteTimeout = ioTimeout
	mc.Loc = time.UTC
	mc.ParseTime = true
	mc.Collation = Collation
	if err := mc.Apply(mysql.Charset(Charset, Collation)); err != nil {
		return nil, fmt.Errorf("database charset: %w", err)
	}
	// Values are sent verbatim as `SET <name>=<value>` after connecting, so
	// they must be valid SQL literals.
	mc.Params = map[string]string{
		"sql_mode":              "'" + SQLMode + "'",
		"time_zone":             "'" + TimeZone + "'",
		"transaction_isolation": "'" + Isolation + "'",
	}

	// Explicitly keep the safe driver defaults; they are part of the
	// security posture, not incidental.
	mc.MultiStatements = false   // no stacked queries
	mc.InterpolateParams = false // server-side placeholders only
	mc.AllowAllFiles = false     // no LOAD DATA LOCAL INFILE from arbitrary paths
	mc.AllowCleartextPasswords = false
	mc.AllowOldPasswords = false
	mc.AllowFallbackToPlaintext = false
	mc.RejectReadOnly = true

	tlsCfg, err := tlsConfig(cfg)
	if err != nil {
		return nil, err
	}
	mc.TLS = tlsCfg

	if log != nil {
		mc.Logger = driverLogger{log: log}
	}
	return mc, nil
}

// driverLogger routes the driver's internal messages (e.g. "unexpected
// EOF") to slog instead of the standard logger on stderr.
type driverLogger struct {
	log *slog.Logger
}

func (l driverLogger) Print(v ...any) {
	l.log.Warn("mysql driver", slog.String("message", fmt.Sprint(v...)))
}

// session holds the server-side values verified after connecting.
type session struct {
	version         string
	sqlMode         string
	charsetClient   string
	charsetConn     string
	charsetResults  string
	collationConn   string
	timeZone        string
	isolation       string
	schemaCharset   sql.NullString // NULL when the schema is not visible
	schemaCollation sql.NullString
}

const sessionQuery = `SELECT VERSION(), @@SESSION.sql_mode,
	@@SESSION.character_set_client, @@SESSION.character_set_connection,
	@@SESSION.character_set_results, @@SESSION.collation_connection,
	@@SESSION.time_zone, @@SESSION.transaction_isolation,
	(SELECT DEFAULT_CHARACTER_SET_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = DATABASE()),
	(SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = DATABASE())`

// verifySession reads the effective settings of one pooled connection. The
// driver applies the same settings to every new connection and fails the
// connection if a SET statement fails, so one sample is representative.
func verifySession(ctx context.Context, pool *sql.DB) error {
	var s session
	err := pool.QueryRowContext(ctx, sessionQuery).Scan(
		&s.version, &s.sqlMode,
		&s.charsetClient, &s.charsetConn, &s.charsetResults, &s.collationConn,
		&s.timeZone, &s.isolation, &s.schemaCharset, &s.schemaCollation,
	)
	if err != nil {
		return fmt.Errorf("reading database session settings: %w", err)
	}
	return s.check()
}

// check validates the session values and reports all deviations at once.
func (s session) check() error {
	var errs []error

	if err := checkServerVersion(s.version); err != nil {
		errs = append(errs, err)
	}

	modes := make(map[string]bool)
	for m := range strings.SplitSeq(s.sqlMode, ",") {
		modes[strings.TrimSpace(m)] = true
	}
	for m := range strings.SplitSeq(SQLMode, ",") {
		if !modes[m] {
			errs = append(errs, fmt.Errorf("session sql_mode lacks %s (got %q)", m, s.sqlMode))
		}
	}

	for name, got := range map[string]string{
		"character_set_client":     s.charsetClient,
		"character_set_connection": s.charsetConn,
		"character_set_results":    s.charsetResults,
	} {
		if got != Charset {
			errs = append(errs, fmt.Errorf("session %s is %q, want %s", name, got, Charset))
		}
	}
	if s.collationConn != Collation {
		errs = append(errs, fmt.Errorf("session collation_connection is %q, want %s", s.collationConn, Collation))
	}
	if s.timeZone != TimeZone {
		errs = append(errs, fmt.Errorf("session time_zone is %q, want %s", s.timeZone, TimeZone))
	}
	if s.isolation != Isolation {
		errs = append(errs, fmt.Errorf("session transaction_isolation is %q, want %s", s.isolation, Isolation))
	}

	switch {
	case !s.schemaCharset.Valid || !s.schemaCollation.Valid:
		errs = append(errs, errors.New("database schema not found or not visible to this user"))
	case s.schemaCharset.String != Charset || s.schemaCollation.String != Collation:
		errs = append(errs, fmt.Errorf("database schema default is %s/%s, want %s/%s "+
			"(ALTER DATABASE ... CHARACTER SET %s COLLATE %s)",
			s.schemaCharset.String, s.schemaCollation.String, Charset, Collation, Charset, Collation))
	}

	if len(errs) > 0 {
		return fmt.Errorf("database does not meet Pentmax requirements: %w", errors.Join(errs...))
	}
	return nil
}

// checkServerVersion accepts Oracle MySQL 8.4 or newer.
func checkServerVersion(v string) error {
	if strings.Contains(strings.ToLower(v), "mariadb") {
		return fmt.Errorf("server %q is MariaDB; Pentmax requires MySQL %d.%d or newer", v, minServerMajor, minServerMinor)
	}
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return fmt.Errorf("cannot parse server version %q", v)
	}
	major, errMajor := strconv.Atoi(parts[0])
	minor, errMinor := strconv.Atoi(parts[1])
	if errMajor != nil || errMinor != nil {
		return fmt.Errorf("cannot parse server version %q", v)
	}
	if major < minServerMajor || (major == minServerMajor && minor < minServerMinor) {
		return fmt.Errorf("server version %s is too old; Pentmax requires MySQL %d.%d or newer", v, minServerMajor, minServerMinor)
	}
	return nil
}
