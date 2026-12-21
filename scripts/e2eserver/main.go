//go:build integration

// Command e2eserver runs the real Pentmax binary for the Playwright
// end-to-end tests (web/playwright.config.ts): it starts MySQL 8.4 in a
// container (internal/db/dbtest, bootstrapped by the production script),
// applies the migrations with `pentmax migrate up`, creates the test
// accounts with `pentmax admin create` (portal accounts with a fixture, see
// seedPortalUsers), starts a renderer with the pinned Typst when it is
// available (startRenderer) and runs `pentmax serve` until interrupted.
// Test-only; requires Docker. If the process is killed hard, testcontainers'
// reaper removes the container.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/renderer"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "listen address for pentmax serve")
	bin := flag.String("bin", "bin/pentmax", "path to the pentmax binary (task build)")
	sessions := flag.String("sessions", "", "write full sessions of extra scan accounts to this file (scripts/zapscan)")
	mailSink := flag.Bool("mail-sink", false, "configure outbound mail to a local sink that discards every message (scripts/zapscan)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, *addr, *bin, *sessions, *mailSink)
	stop()
	if err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintln(os.Stderr, "e2eserver:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, addr, bin, sessionsFile string, mailSink bool) error {
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("pentmax binary not found (run 'task build'): %w", err)
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address: %w", err)
	}

	startCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	srv, err := dbtest.Start(startCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("starting MySQL: %w", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = srv.Terminate(stopCtx)
	}()

	cfg, _, err := srv.NewDatabase(ctx)
	if err != nil {
		return err
	}

	secrets, err := os.MkdirTemp("", "pentmax-e2e-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(secrets) }()
	auditKey := make([]byte, 32)
	_, _ = rand.Read(auditKey)
	storageKey := make([]byte, 32)
	_, _ = rand.Read(storageKey)
	appFile, migFile, keysFile := filepath.Join(secrets, "app"), filepath.Join(secrets, "mig"), filepath.Join(secrets, "audit")
	storageKeysFile := filepath.Join(secrets, "storage")
	mfaKey := make([]byte, 32)
	_, _ = rand.Read(mfaKey)
	mfaKeysFile := filepath.Join(secrets, "mfa")
	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	vaultKeysFile := filepath.Join(secrets, "vault")
	for path, s := range map[string]string{
		appFile: cfg.AppPassword.Reveal(), migFile: cfg.MigratePassword.Reveal(), keysFile: hex.EncodeToString(auditKey),
		storageKeysFile: base64.RawURLEncoding.EncodeToString(storageKey), mfaKeysFile: base64.RawURLEncoding.EncodeToString(mfaKey),
		vaultKeysFile: base64.RawURLEncoding.EncodeToString(vaultKey),
	} {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			return err
		}
	}

	env := append(environWithoutPentmax(),
		"PENTMAX_SERVER_LISTEN_ADDRESS="+addr,
		"PENTMAX_DATABASE_HOST="+cfg.Host,
		"PENTMAX_DATABASE_PORT="+strconv.Itoa(cfg.Port),
		"PENTMAX_DATABASE_NAME="+cfg.Name,
		"PENTMAX_DATABASE_APP_USER="+cfg.AppUser,
		"PENTMAX_DATABASE_MIGRATE_USER="+cfg.MigrateUser,
		"PENTMAX_DATABASE_APP_PASSWORD_FILE="+appFile,
		"PENTMAX_DATABASE_MIGRATE_PASSWORD_FILE="+migFile,
		"PENTMAX_AUDIT_KEYS_FILE="+keysFile,
		"PENTMAX_STORAGE_KEYS_FILE="+storageKeysFile,
		"PENTMAX_MFA_KEYS_FILE="+mfaKeysFile,
		"PENTMAX_VAULT_KEYS_FILE="+vaultKeysFile,
		// The browser opens http://localhost:PORT (web/playwright.config.ts):
		// WebAuthn needs a domain as the relying party ID.
		"PENTMAX_MFA_WEBAUTHN_RP_ID=localhost",
		"PENTMAX_MFA_WEBAUTHN_ORIGINS=http://localhost:"+port,
		"PENTMAX_STORAGE_PATH="+filepath.Join(secrets, "files"),
		"PENTMAX_REPORTS_TEMPLATES_PATH="+filepath.Join(secrets, "templates"),
	)

	migrate := exec.CommandContext(ctx, bin, "migrate", "up")
	migrate.Env, migrate.Stdout, migrate.Stderr = env, os.Stdout, os.Stderr
	if err := migrate.Run(); err != nil {
		return fmt.Errorf("migrate up: %w", err)
	}
	if err := seedUsers(ctx, bin, env); err != nil {
		return fmt.Errorf("seeding users: %w", err)
	}
	if err := seedPortalUsers(ctx, cfg); err != nil {
		return fmt.Errorf("seeding portal users: %w", err)
	}
	if sessionsFile != "" {
		if err := seedScanSessions(ctx, cfg, sessionsFile); err != nil {
			return fmt.Errorf("seeding scan sessions: %w", err)
		}
	}
	// The seeding is audited; the chain must verify with the real binary.
	verify := exec.CommandContext(ctx, bin, "audit", "verify")
	verify.Env, verify.Stdout, verify.Stderr = env, os.Stdout, os.Stderr
	if err := verify.Run(); err != nil {
		return fmt.Errorf("audit verify: %w", err)
	}
	// Every Playwright test signs in from 127.0.0.1; the per-client limit
	// is covered by Go tests and would only make the e2e suite flaky.
	env = append(env, "PENTMAX_AUTH_LOGIN_RATE_LIMIT=10000")
	// A second report locale exercises the finding library's fallback.
	env = append(env, "PENTMAX_REPORTS_LOCALES=en,de")
	// Report versions render with the pinned Typst when it is there.
	rendererURL, rendererToken, stopRenderer, err := startRenderer()
	if err != nil {
		return err
	}
	defer stopRenderer()
	if rendererURL != "" {
		tokenFile := filepath.Join(secrets, "renderer")
		if err := os.WriteFile(tokenFile, []byte(rendererToken), 0o600); err != nil {
			return err
		}
		env = append(env, "PENTMAX_RENDERER_URL="+rendererURL, "PENTMAX_RENDERER_TOKEN_FILE="+tokenFile)
	}
	if mailSink {
		mailPort, stopSink, err := startMailSink(ctx)
		if err != nil {
			return err
		}
		defer stopSink()
		// mail.tls none is the explicit opt-out the configuration requires; the
		// sink is on the loopback.
		env = append(env, "PENTMAX_MAIL_SMTP_HOST=127.0.0.1", "PENTMAX_MAIL_SMTP_PORT="+strconv.Itoa(mailPort),
			"PENTMAX_MAIL_TLS=none", "PENTMAX_MAIL_FROM=Pentmax <pentmax@e2e.test>")
	}

	serve := exec.CommandContext(ctx, bin, "serve")
	serve.Env, serve.Stdout, serve.Stderr = env, os.Stdout, os.Stderr
	serve.WaitDelay = 20 * time.Second
	if err := serve.Run(); err != nil && ctx.Err() == nil {
		return fmt.Errorf("serve: %w", err)
	}
	return ctx.Err()
}

// pinnedTool returns the path of a pinned tool: $env, else the toolfetch
// cache (.tools/<file>), else "".
func pinnedTool(env, file string) (string, error) {
	if p := os.Getenv(env); p != "" {
		return p, nil
	}
	p := filepath.Join(".tools", file)
	if runtime.GOOS == "windows" {
		p += ".exe"
	}
	if _, err := os.Stat(p); err != nil {
		return "", nil //nolint:nilerr // not fetched: run without it
	}
	return filepath.Abs(p)
}

// startRenderer runs the renderer in this process with the pinned Typst
// ($PENTMAX_TEST_TYPST, else the toolfetch cache), so that report versions
// render as in production, and the pinned Pandoc for DOCX. Without
// Typst it returns no URL and pentmax runs without a renderer, unless
// PENTMAX_REQUIRE_TYPST=1 (CI); without Pandoc the renderer answers DOCX
// requests with unsupported, unless PENTMAX_REQUIRE_PANDOC=1 (CI).
func startRenderer() (url, token string, stop func(), err error) {
	typst, err := pinnedTool("PENTMAX_TEST_TYPST", "typst-"+rendertest.Version)
	if err != nil {
		return "", "", nil, err
	}
	pandoc, err := pinnedTool("PENTMAX_TEST_PANDOC", "pandoc-"+rendertest.PandocVersion)
	if err != nil {
		return "", "", nil, err
	}
	if pandoc == "" && os.Getenv("PENTMAX_REQUIRE_PANDOC") == "1" {
		return "", "", nil, errors.New("pandoc " + rendertest.PandocVersion + " not found; run `go run ./scripts/toolfetch pandoc`")
	}
	if typst == "" {
		if os.Getenv("PENTMAX_REQUIRE_TYPST") == "1" {
			return "", "", nil, errors.New("typst " + rendertest.Version + " not found; run `go run ./scripts/toolfetch typst`")
		}
		_, _ = fmt.Fprintln(os.Stderr, "e2eserver: no Typst, running without a renderer")
		return "", "", func() {}, nil
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token = hex.EncodeToString(b)
	work, err := os.MkdirTemp("", "pentmax-e2e-render-")
	if err != nil {
		return "", "", nil, err
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	srv := &http.Server{
		Handler: renderer.New(renderer.Options{
			Token: config.NewSecret(token), Typst: typst, TypstVersion: "typst " + rendertest.Version, Version: "e2e",
			Pandoc: pandoc, PandocVersion: "pandoc " + rendertest.PandocVersion, PandocMaxHeap: "512m",
			WorkDir: work, Timeout: 2 * time.Minute, MaxBundleBytes: 64 << 20, MaxOutputBytes: 64 << 20,
			Log: slog.New(slog.DiscardHandler),
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	return "http://" + ln.Addr().String(), token, func() {
		_ = srv.Close()
		_ = os.RemoveAll(work)
	}, nil
}

// testUser is an account the Playwright tests sign in with.
type testUser struct{ email, name, role, password string }

// testUsers: keep in sync with web/e2e/users.ts. Test-only credentials for
// a throw-away database.
var testUsers = []testUser{
	{"ada.admin@example.test", "Ada Admin", "admin", "violet otter balances 42 teacups"},
	{"pete.pentester@example.test", "Pete Pentester", "pentester", "copper heron sings 9 old tunes"},
}

// portalUser is a portal account of the end-to-end tests.
type portalUser struct {
	email, name, password string
	// temporary: the password must be changed at the first sign-in.
	temporary bool
}

// portalUsers: keep in sync with web/e2e/users.ts.
var portalUsers = []portalUser{
	{"carol.client@example.test", "Carol Client", "amber falcon reads 7 quiet maps", false},
	{"paula.portal@example.test", "Paula Portal", "temporary marble kite 31", true},
}

// seedPortalUsers creates the portal accounts, each linked to a client
// through a contact. Pentmax creates portal accounts only from contacts by
// invitation, which does not exist yet; until then the
// fixture writes them directly with the application account.
func seedPortalUsers(ctx context.Context, cfg config.Database) error {
	pool, err := db.Open(ctx, cfg, db.RoleApp, nil)
	if err != nil {
		return err
	}
	defer func() { _ = pool.Close() }()
	q, hasher := store.New(pool), auth.NewHasher()
	for _, u := range portalUsers {
		hash, err := hasher.Hash(ctx, u.password)
		if err != nil {
			return err
		}
		uid, err := id.New()
		if err != nil {
			return err
		}
		if err := q.CreateUser(ctx, store.CreateUserParams{
			// Test fixture data, not an access decision.
			ID: uid, Email: u.email, DisplayName: u.name, Role: string(identity.RoleClient), // nosemgrep: pentmax.go.permission-check-outside-policy
			PasswordHash:       sql.NullString{String: hash, Valid: true},
			PasswordChangedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
			MustChangePassword: u.temporary,
		}); err != nil {
			return fmt.Errorf("%s: %w", u.email, err)
		}
		if _, err := dbtest.LinkPortalUser(ctx, pool, uid); err != nil {
			return fmt.Errorf("%s: %w", u.email, err)
		}
	}
	return nil
}

// seedUsers creates the test accounts the way an operator bootstraps an
// installation: `pentmax admin create` with the password on stdin.
// This keeps the bootstrap path under end-to-end test.
func seedUsers(ctx context.Context, bin string, env []string) error {
	for _, u := range testUsers {
		//nolint:gosec // G204: test-only; arguments come from the constant testUsers table, no shell is involved.
		cmd := exec.CommandContext(ctx, bin, "admin", "create",
			"-email", u.email, "-name", u.name, "-role", u.role, "-password-stdin")
		cmd.Env, cmd.Stdin, cmd.Stdout = env, strings.NewReader(u.password+"\n"), os.Stdout
		// stderr carries the forwarded audit events; keep it for debugging.
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", u.email, err)
		}
	}
	return nil
}

// environWithoutPentmax drops inherited PENTMAX_* variables, which would
// otherwise be rejected or override the test configuration.
func environWithoutPentmax() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), config.EnvPrefix) {
			out = append(out, kv)
		}
	}
	return out
}
