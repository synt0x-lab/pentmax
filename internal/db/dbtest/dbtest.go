//go:build integration

// Package dbtest is the integration-test harness: it runs a real MySQL 8.4
// server in a container (testcontainers-go) and hands every test an isolated
// schema with its own application and migration accounts.
//
// The accounts are created by the production bootstrap script
// deploy/mysql/init/10-pentmax-users.sh, not by test-only SQL: the server's
// initial schema exercises the image's init path (script sourced by
// docker-entrypoint.sh), every per-test schema exercises the re-run path
// (script executed with docker exec). Tests therefore verify the real
// privilege model.
//
// Requires a running Docker daemon. Run with `task test:integration`.
package dbtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// Image is the MySQL image used by the tests, pinned by digest (MySQL
// 8.4.13.1, multi-arch index). Update together with the Compose files.
const Image = "mysql:8.4@sha256:2eefa37102820b382a2655dd5f0d3c237dc9e7101881cf8606f0552b134676ac"

const (
	scriptInContainer = "/docker-entrypoint-initdb.d/10-pentmax-users.sh"
	startupTimeout    = 3 * time.Minute
	// maxSecretAttempts bounds the retries for random passwords that trip
	// the placeholder heuristic; a persistent failure is a bug, not bad luck.
	maxSecretAttempts = 20
	// auditKeyFixture only completes the configuration that NewDatabase
	// validates; it signs nothing.
	auditKeyFixture = "Mz7Hq2Vx9Lk4Tc8Rb1Wn6Pf3Jd5Gy0Su9Ea2Ko" // Test fixture. gitleaks:allow
	// storageKeyFixture completes the configuration likewise; it encrypts
	// nothing.
	storageKeyFixture = "xx0EppzB5zT9figd80wWCurtOM16o7otrvjLrQv9tr4" // Test fixture. gitleaks:allow
	// mfaKeyFixture completes the MFA settings likewise.
	mfaKeyFixture = "ckQx3hGGCKrP_HpnsNVnngkqMTZ689Pn9ATIjFNtU2Y" // Test fixture. gitleaks:allow
	// vaultKeyFixture completes the vault settings likewise.
	vaultKeyFixture = "KpfuQNlOfcuiGxSiwn0Lm2bF0GL6AQIgXdAbCpKZBFo" // Test fixture. gitleaks:allow
)

// Server is a running MySQL container.
type Server struct {
	container    testcontainers.Container
	host         string
	port         int
	rootPassword string
	// dropSlot lets one schema be dropped at a time. MySQL serializes
	// DROP DATABASE on its data dictionary, and a migrated schema has some
	// 120 tablespaces (the FULLTEXT indexes add auxiliary tables),
	// so parallel tests ending together queued behind each other and ran
	// out of their cleanup time while waiting. Waiting
	// for the slot is not counted against a drop's own timeout.
	dropSlot chan struct{}
	// docker serializes the Docker API calls on the container.
	// testcontainers-go's CopyToContainer closes the provider's Docker
	// client when it returns, and the client's HTTP transport is shared by
	// every call on the container: a request of a parallel test in flight at
	// that moment failed with "http: CloseIdleConnections called" (the
	// archive PUT is not idempotent, so net/http does not retry it).
	docker sync.Mutex
}

// Main starts the server, runs the tests and stops the server. Use it from
// TestMain:
//
//	var mysqlServer *dbtest.Server
//	func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }
func Main(m *testing.M, srv **Server) int {
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	s, err := Start(ctx)
	if err != nil && reaperNotReady(err) {
		// Each test package starts testcontainers-go's Reaper (Ryuk)
		// container first. On a loaded Docker Desktop it can miss the 60 s
		// the library waits for it (a limit no option changes) or be asked
		// for its port before Docker mapped one; the second attempt finds it
		// running. Only Reaper failures are retried, once, within the same
		// startup budget.
		_, _ = fmt.Fprintf(os.Stderr, "dbtest: the Reaper container failed to start, retrying once: %v\n", err)
		s, err = Start(ctx)
	}
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "dbtest: starting MySQL: %v\n", err)
		return 1
	}
	*srv = s

	code := m.Run()

	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Minute)
	defer stopCancel()
	if err := testcontainers.TerminateContainer(s.container, testcontainers.StopContext(stopCtx)); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "dbtest: stopping MySQL: %v\n", err)
	}
	return code
}

// reaperNotReady reports whether err is a failure to start testcontainers-
// go's Reaper container. The library has no error value for it; its
// messages carry "create container: reaper: " (v0.44), for example "...:
// wait for reaper <id>: context deadline exceeded" or "...: port endpoint:
// invalid port".
func reaperNotReady(err error) bool {
	return strings.Contains(err.Error(), "create container: reaper: ")
}

// Start runs a MySQL container whose data directory is initialized with the
// bootstrap script (sourced by the image's entrypoint).
func Start(ctx context.Context) (*Server, error) {
	script, err := scriptPath()
	if err != nil {
		return nil, err
	}
	rootPassword, err := Secret()
	if err != nil {
		return nil, err
	}
	appPassword, err := Secret()
	if err != nil {
		return nil, err
	}
	migratePassword, err := Secret()
	if err != nil {
		return nil, err
	}

	c, err := testcontainers.Run(ctx, Image,
		testcontainers.WithExposedPorts("3306/tcp"),
		// The first option is the same as in deploy/compose.yaml: it lets the
		// migrate account create the audit triggers with binary logging on.
		// The others, and the data directory on tmpfs,
		// are for tests only: the data of a throw-away container
		// need not survive a crash, and without fsync a migrated schema
		// takes 0.9 s instead of 2.7 s. Binary logging stays on, so trigger
		// creation is checked as in production.
		testcontainers.WithCmd(
			"--log-bin-trust-function-creators=ON",
			"--innodb-flush-log-at-trx-commit=0",
			"--sync-binlog=0",
			"--innodb-doublewrite=OFF",
		),
		testcontainers.WithTmpfs(map[string]string{"/var/lib/mysql": "rw"}),
		testcontainers.WithEnv(map[string]string{
			// Test-only random value; never leaves the test process and
			// the throw-away container.
			"MYSQL_ROOT_PASSWORD": rootPassword,
		}),
		testcontainers.WithFiles(
			// Mode 0644: the entrypoint sources non-executable scripts,
			// which is the path that uses docker_process_sql.
			testcontainers.ContainerFile{HostFilePath: script, ContainerFilePath: scriptInContainer, FileMode: 0o644},
			testcontainers.ContainerFile{
				Reader: strings.NewReader(appPassword), ContainerFilePath: "/run/secrets/db_app_password", FileMode: 0o444,
			},
			testcontainers.ContainerFile{
				Reader: strings.NewReader(migratePassword), ContainerFilePath: "/run/secrets/db_migrate_password", FileMode: 0o444,
			},
		),
		// WithWaitStrategy would cap the combined wait at 60 s regardless of
		// the per-strategy timeouts; with several test packages initializing
		// MySQL in parallel on Docker Desktop that is not enough.
		testcontainers.WithWaitStrategyAndDeadline(startupTimeout,
			wait.ForLog(`ready for connections.*port: 3306 `).AsRegexp().WithStartupTimeout(startupTimeout),
			wait.ForListeningPort("3306/tcp").WithStartupTimeout(startupTimeout),
		),
	)
	if err != nil {
		if c != nil {
			_ = testcontainers.TerminateContainer(c)
		}
		return nil, err
	}

	host, err := c.Host(ctx)
	if err != nil {
		return nil, err
	}
	mapped, err := c.MappedPort(ctx, "3306/tcp")
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(mapped.Port())
	if err != nil {
		return nil, err
	}

	s := &Server{container: c, host: host, port: port, rootPassword: rootPassword, dropSlot: make(chan struct{}, 1)}
	if err := s.verifyInitScriptRan(ctx); err != nil {
		_ = testcontainers.TerminateContainer(c)
		return nil, err
	}
	return s, nil
}

// verifyInitScriptRan checks that the entrypoint created the default schema
// and accounts.
func (s *Server) verifyInitScriptRan(ctx context.Context) error {
	root, err := s.rootDB("mysql")
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	var n int
	err = root.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM mysql.user WHERE user IN ('pentmax_app', 'pentmax_migrate')`).Scan(&n)
	if err != nil {
		return err
	}
	if n != 2 {
		return fmt.Errorf("bootstrap script did not run during initialization (%d of 2 accounts found)", n)
	}
	return nil
}

// Database creates an isolated schema with its own accounts (NewDatabase)
// and drops everything when the test ends.
func (s *Server) Database(t *testing.T) config.Database {
	t.Helper()
	cfg, drop, err := s.NewDatabase(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.dropSlot <- struct{}{}
		defer func() { <-s.dropSlot }()
		// t.Context() is already cancelled when cleanups run. The drop
		// waits for the DDL of parallel tests' migrations: on a loaded
		// machine that took more than 30 seconds.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := drop(ctx); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	return cfg
}

// AppDB creates an isolated, fully migrated schema and returns a connection
// pool of its application (DML-only) account, closed when the test ends.
func (s *Server) AppDB(t *testing.T) *sql.DB {
	t.Helper()
	cfg := s.Database(t)
	mig, err := db.Open(t.Context(), cfg, db.RoleMigrate, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mig.Close() }()
	m, err := db.NewMigrator(mig, cfg.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	app, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

// NewDatabase creates an isolated schema with its own accounts by executing
// the bootstrap script in the container. The returned configuration is
// complete and valid for both purposes; drop removes schema and accounts.
func (s *Server) NewDatabase(ctx context.Context) (cfg config.Database, drop func(context.Context) error, err error) {
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	name := "t_" + hex.EncodeToString(suffix)

	cfg = config.Default().Database
	cfg.Host = s.host
	cfg.Port = s.port
	cfg.Name = name
	cfg.AppUser = name + "_app"
	cfg.MigrateUser = name + "_mig"
	cfg.MaxOpenConns = 5
	cfg.MaxIdleConns = 2
	for attempt := 1; ; attempt++ {
		if attempt > maxSecretAttempts {
			// Not chance: the configuration around the database section no
			// longer validates (e.g. a newly required key).
			full := config.Default()
			full.Database = cfg
			full.Audit.Keys = config.NewSecret(auditKeyFixture)
			full.Storage.Keys = config.NewSecret(storageKeyFixture)
			full.MFA.Keys = config.NewSecret(mfaKeyFixture)
			full.Vault.Keys = config.NewSecret(vaultKeyFixture)
			full.Vault.Keys = config.NewSecret(vaultKeyFixture)
			full.MFA.WebAuthnRPID, full.MFA.WebAuthnOrigins = "localhost", "http://localhost"
			return cfg, nil, fmt.Errorf("no valid database configuration after %d attempts: %w",
				maxSecretAttempts, errors.Join(full.Validate(config.PurposeServe), full.Validate(config.PurposeMigrate)))
		}
		app, err := Secret()
		if err != nil {
			return cfg, nil, err
		}
		mig, err := Secret()
		if err != nil {
			return cfg, nil, err
		}
		cfg.AppPassword, cfg.MigratePassword = config.NewSecret(app), config.NewSecret(mig)
		// Random values can, rarely, trip the placeholder heuristic. The
		// serve purpose also requires audit keys; a fixture
		// satisfies it, the database section is what is checked here.
		full := config.Default()
		full.Database = cfg
		full.Audit.Keys = config.NewSecret(auditKeyFixture)
		full.Storage.Keys = config.NewSecret(storageKeyFixture)
		full.MFA.Keys = config.NewSecret(mfaKeyFixture)
		full.Vault.Keys = config.NewSecret(vaultKeyFixture)
		full.MFA.WebAuthnRPID, full.MFA.WebAuthnOrigins = "localhost", "http://localhost"
		if full.Validate(config.PurposeServe) == nil && full.Validate(config.PurposeMigrate) == nil {
			break
		}
	}

	dir := "/tmp/" + name
	appFile, migFile := dir+"/app", dir+"/mig"
	for path, secret := range map[string]config.Secret{appFile: cfg.AppPassword, migFile: cfg.MigratePassword} {
		s.docker.Lock()
		err := s.container.CopyToContainer(ctx, []byte(secret.Reveal()), path, 0o444)
		s.docker.Unlock()
		if err != nil {
			return cfg, nil, fmt.Errorf("copying secret: %w", err)
		}
	}

	out, err := s.Exec(ctx, []string{"bash", scriptInContainer},
		"PENTMAX_DATABASE_NAME="+cfg.Name,
		"PENTMAX_DATABASE_APP_USER="+cfg.AppUser,
		"PENTMAX_DATABASE_MIGRATE_USER="+cfg.MigrateUser,
		"PENTMAX_DATABASE_APP_PASSWORD_FILE="+appFile,
		"PENTMAX_DATABASE_MIGRATE_PASSWORD_FILE="+migFile,
	)
	if err != nil {
		return cfg, nil, fmt.Errorf("bootstrap script: %w\n%s", err, out)
	}

	drop = func(ctx context.Context) error {
		root, err := s.rootDB("")
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()
		var errs []error
		for _, stmt := range []string{
			"DROP DATABASE IF EXISTS `" + cfg.Name + "`",
			"DROP USER IF EXISTS '" + cfg.AppUser + "'@'%', '" + cfg.MigrateUser + "'@'%'",
		} {
			if _, err := root.ExecContext(ctx, stmt); err != nil {
				errs = append(errs, fmt.Errorf("%q: %w", stmt, err))
			}
		}
		_, _ = s.Exec(ctx, []string{"rm", "-rf", dir})
		return errors.Join(errs...)
	}
	return cfg, drop, nil
}

// Terminate stops and removes the container.
func (s *Server) Terminate(ctx context.Context) error {
	return testcontainers.TerminateContainer(s.container, testcontainers.StopContext(ctx))
}

// Exec runs cmd in the container with additional environment variables and
// returns its combined output; a non-zero exit status is an error.
func (s *Server) Exec(ctx context.Context, cmd []string, env ...string) (string, error) {
	s.docker.Lock()
	defer s.docker.Unlock()
	code, r, err := s.container.Exec(ctx, cmd, tcexec.Multiplexed(), tcexec.WithEnv(env))
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if r != nil {
		_, _ = io.Copy(&buf, r)
	}
	if code != 0 {
		return buf.String(), fmt.Errorf("%s exited with status %d", cmd[0], code)
	}
	return buf.String(), nil
}

// Root returns a root connection (closed when the test ends) for setup and
// assertions that need administrative rights.
func (s *Server) Root(t *testing.T) *sql.DB {
	t.Helper()
	db, err := s.rootDB("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func (s *Server) rootDB(schema string) (*sql.DB, error) {
	mc := mysql.NewConfig()
	mc.User = "root"
	mc.Passwd = s.rootPassword
	mc.Net = "tcp"
	mc.Addr = s.host + ":" + strconv.Itoa(s.port)
	mc.DBName = schema
	mc.ParseTime = true
	c, err := mysql.NewConnector(mc)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(c), nil
}

// CopyFromContainer reads a file from the container. It reads through
// `cat` in the container because the Docker copy API does not see files on
// a tmpfs mount, where the data directory lives.
func (s *Server) CopyFromContainer(ctx context.Context, path string) ([]byte, error) {
	out, err := s.Exec(ctx, []string{"cat", "--", path})
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w: %s", path, err, out)
	}
	return []byte(out), nil
}

// Secret returns a random 32-character value suitable as a password.
func Secret() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// Base64url without padding would be fine too; hex keeps the value free
	// of characters that need quoting anywhere.
	return hex.EncodeToString(b)[:32], nil
}

// scriptPath locates the bootstrap script relative to this source file.
func scriptPath() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("cannot determine source location")
	}
	p := filepath.Join(filepath.Dir(file), "..", "..", "..", "deploy", "mysql", "init", "10-pentmax-users.sh")
	if _, err := os.Stat(p); err != nil {
		return "", err
	}
	return p, nil
}

// AddMFAFactor gives the user uid a placeholder TOTP factor, so that the
// user may hold a full session. The secret is not a sealed
// value: tests that verify codes use the mfa package instead.
func AddMFAFactor(t *testing.T, pool *sql.DB, uid id.ID) {
	t.Helper()
	if _, err := pool.ExecContext(t.Context(),
		"INSERT INTO mfa_totp (user_id, key_id, secret_sealed, last_step, created_at) VALUES (?, '0000000000000000', ?, 0, UTC_TIMESTAMP(6))",
		uid, make([]byte, 48)); err != nil {
		t.Fatalf("adding an MFA factor: %v", err)
	}
}
