package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validSecret is a random-looking test fixture that passes validation.
const validSecret = "R7vKq2Lw9XzT4bNm8PcY" //nolint:gosec // G101: test fixture. gitleaks:allow

const validAuditKey = "Wq3Zt8Rm2Kp7Xv4Nb9Lc6Hd1Fj5Gs0Ty3Ue8Ia" // Test fixture. gitleaks:allow

// validStorageKey is 32 random bytes in base64url (storage.keys).
const validStorageKey = "xx0EppzB5zT9figd80wWCurtOM16o7otrvjLrQv9tr4" // Test fixture. gitleaks:allow

func runCmd(t *testing.T, ctx context.Context, environ []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runCmdEnv(t, ctx, env{stdin: strings.NewReader(""), environ: environ}, args...)
}

// runCmdEnv runs a command with e (stdin, readPassword); stdout and stderr
// are captured.
func runCmdEnv(t *testing.T, ctx context.Context, e env, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	e.stdout, e.stderr = &out, &errOut
	code = run(ctx, args, e)
	return code, out.String(), errOut.String()
}

func TestAdminPasswordInput(t *testing.T) {
	t.Parallel()

	const pw = "violet otter balances 42 teacups"
	// The configuration error after reading the password proves the input
	// was accepted; the database part is covered by integration tests.
	code, _, stderr := runCmdEnv(t, t.Context(), env{stdin: strings.NewReader(pw + "\r\nignored\n")},
		"admin", "set-password", "-email", "a@example.test", "-password-stdin")
	if code != exitConfig {
		t.Errorf("stdin password: code %d, stderr %s", code, stderr)
	}

	code, _, stderr = runCmdEnv(t, t.Context(), env{stdin: strings.NewReader("\n")},
		"admin", "set-password", "-email", "a@example.test", "-password-stdin")
	if code != exitUsage || !strings.Contains(stderr, "no password on stdin") {
		t.Errorf("empty stdin: code %d, stderr %s", code, stderr)
	}

	answers := []string{pw, pw + "x"}
	prompt := func(string) ([]byte, error) {
		a := answers[0]
		answers = answers[1:]
		return []byte(a), nil
	}
	code, _, stderr = runCmdEnv(t, t.Context(), env{stdin: strings.NewReader(""), readPassword: prompt},
		"admin", "set-password", "-email", "a@example.test")
	if code != exitUsage || !strings.Contains(stderr, "do not match") {
		t.Errorf("mismatch: code %d, stderr %s", code, stderr)
	}
	if strings.Contains(stderr, pw) {
		t.Error("password echoed in output")
	}
}

func secretFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunCommands(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no arguments", args: nil, wantCode: exitUsage, wantStderr: "Usage:"},
		{name: "unknown command", args: []string{"frobnicate"}, wantCode: exitUsage, wantStderr: "unknown command"},
		{name: "version", args: []string{"version"}, wantCode: exitOK, wantStdout: "pentmax "},
		{name: "version flag", args: []string{"--version"}, wantCode: exitOK, wantStdout: "pentmax "},
		{name: "version with extra args", args: []string{"version", "x"}, wantCode: exitUsage, wantStderr: "Usage:"},
		{name: "help", args: []string{"help"}, wantCode: exitOK, wantStdout: "Usage:"},
		{name: "migrate without subcommand", args: []string{"migrate"}, wantCode: exitUsage, wantStderr: "Usage: pentmax migrate"},
		{name: "migrate unknown subcommand", args: []string{"migrate", "sideways"}, wantCode: exitUsage, wantStderr: "unknown subcommand"},
		{name: "migrate help", args: []string{"migrate", "help"}, wantCode: exitOK, wantStdout: "Subcommands:"},
		{name: "migrate down requires -yes", args: []string{"migrate", "down"}, wantCode: exitUsage, wantStderr: "re-run with -yes"},
		{name: "migrate -yes only for down", args: []string{"migrate", "up", "-yes"}, wantCode: exitUsage, wantStderr: "only valid for 'down'"},
		{name: "migrate unexpected argument", args: []string{"migrate", "up", "now"}, wantCode: exitUsage, wantStderr: "unexpected arguments"},
		{name: "migrate missing password", args: []string{"migrate", "status"}, wantCode: exitConfig, wantStderr: "PENTMAX_DATABASE_MIGRATE_PASSWORD_FILE): is required"},
		{name: "admin without subcommand", args: []string{"admin"}, wantCode: exitUsage, wantStderr: "Usage: pentmax admin"},
		{name: "admin help", args: []string{"admin", "help"}, wantCode: exitOK, wantStdout: "set-password"},
		{name: "admin unknown subcommand", args: []string{"admin", "delete"}, wantCode: exitUsage, wantStderr: "unknown subcommand"},
		{name: "admin create needs email", args: []string{"admin", "create", "-name", "A"}, wantCode: exitUsage, wantStderr: "-email is required"},
		{name: "admin create needs name", args: []string{"admin", "create", "-email", "a@example.test"}, wantCode: exitUsage, wantStderr: "-name is required"},
		{name: "admin flag not valid for subcommand", args: []string{"admin", "unlock", "-email", "a@example.test", "-temporary"}, wantCode: exitUsage, wantStderr: "-temporary is not valid"},
		// end-sessions: exactly one target, -yes only and always with -all.
		{name: "end-sessions needs a target", args: []string{"admin", "end-sessions"}, wantCode: exitUsage, wantStderr: "give either -email or -all"},
		{name: "end-sessions not both targets", args: []string{"admin", "end-sessions", "-all", "-yes", "-email", "a@example.test"}, wantCode: exitUsage, wantStderr: "give either -email or -all"},
		{name: "end-sessions all needs yes", args: []string{"admin", "end-sessions", "-all", "-tokens"}, wantCode: exitUsage, wantStderr: "confirm with -yes"},
		{name: "end-sessions yes only with all", args: []string{"admin", "end-sessions", "-email", "a@example.test", "-yes"}, wantCode: exitUsage, wantStderr: "-yes is only needed with -all"},
		{name: "end-sessions flag of another subcommand", args: []string{"admin", "end-sessions", "-email", "a@example.test", "-temporary"}, wantCode: exitUsage, wantStderr: "-temporary is not valid"},
		{name: "all not valid elsewhere", args: []string{"admin", "unlock", "-email", "a@example.test", "-all"}, wantCode: exitUsage, wantStderr: "-all is not valid"},
		{name: "admin invalid role", args: []string{"admin", "create", "-email", "a@example.test", "-name", "A", "-role", "root"}, wantCode: exitUsage, wantStderr: "invalid -role"},
		// Portal accounts come from client contacts.
		{name: "admin client role", args: []string{"admin", "create", "-email", "c@example.test", "-name", "C", "-role", "client"}, wantCode: exitUsage, wantStderr: "portal accounts are created from client contacts"},
		{name: "admin password needs terminal or stdin", args: []string{"admin", "set-password", "-email", "a@example.test"}, wantCode: exitUsage, wantStderr: "not a terminal; use -password-stdin"},
		{name: "admin no password argument", args: []string{"admin", "create", "-email", "a@example.test", "-name", "A", "-password", "x"}, wantCode: exitUsage, wantStderr: "flag provided but not defined: -password"},
		{name: "admin list needs configuration", args: []string{"admin", "list"}, wantCode: exitConfig, wantStderr: "PENTMAX_DATABASE_APP_PASSWORD_FILE): is required"},
		{name: "audit without subcommand", args: []string{"audit"}, wantCode: exitUsage, wantStderr: "Usage: pentmax audit verify"},
		{name: "audit help", args: []string{"audit", "help"}, wantCode: exitOK, wantStdout: "Exit status"},
		{name: "audit unknown subcommand", args: []string{"audit", "repair"}, wantCode: exitUsage, wantStderr: "unknown subcommand"},
		{name: "audit verify unexpected argument", args: []string{"audit", "verify", "now"}, wantCode: exitUsage, wantStderr: "unexpected arguments"},
		{name: "audit verify needs configuration", args: []string{"audit", "verify"}, wantCode: exitConfig, wantStderr: "PENTMAX_AUDIT_KEYS_FILE): is required"},
		{name: "retention without subcommand", args: []string{"retention"}, wantCode: exitUsage, wantStderr: "Usage: pentmax retention plan"},
		{name: "retention help", args: []string{"retention", "help"}, wantCode: exitOK, wantStdout: "Changes nothing"},
		{name: "retention unknown subcommand", args: []string{"retention", "purge"}, wantCode: exitUsage, wantStderr: "unknown subcommand"},
		{name: "retention plan unexpected argument", args: []string{"retention", "plan", "now"}, wantCode: exitUsage, wantStderr: "unexpected arguments"},
		{name: "retention plan needs configuration", args: []string{"retention", "plan"}, wantCode: exitConfig, wantStderr: "PENTMAX_DATABASE_APP_PASSWORD_FILE): is required"},
		{name: "serve unexpected argument", args: []string{"serve", "now"}, wantCode: exitUsage, wantStderr: "unexpected arguments"},
		{name: "serve unknown flag", args: []string{"serve", "-port", "1"}, wantCode: exitUsage, wantStderr: "flag provided but not defined"},
		{name: "serve help", args: []string{"serve", "-h"}, wantCode: exitOK, wantStderr: "-config"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := runCmd(t, t.Context(), nil, tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr)
			}
			if !strings.Contains(stdout, tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout, tt.wantStdout)
			}
			if !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantStderr)
			}
		})
	}
}

// TestServeRefusesInvalidConfiguration covers the acceptance criterion:
// the process refuses to start on invalid or placeholder secrets.
func TestServeRefusesInvalidConfiguration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		environ     func(t *testing.T) []string
		mustNotLeak string // value that must not appear in any output
		wantErr     string
	}{
		{
			name:    "missing database password",
			environ: func(*testing.T) []string { return nil },
			wantErr: "PENTMAX_DATABASE_APP_PASSWORD_FILE): is required",
		},
		{
			name: "placeholder password",
			environ: func(t *testing.T) []string {
				return []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, "CHANGE_ME_CHANGE_ME_CHANGE_ME\n")}
			},
			mustNotLeak: "CHANGE_ME_CHANGE_ME_CHANGE_ME",
			wantErr:     "placeholder",
		},
		{
			name: "short password",
			environ: func(t *testing.T) []string {
				return []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, "Xy7#kq2Lm")}
			},
			mustNotLeak: "Xy7#kq2Lm",
			wantErr:     "at least 16 characters",
		},
		{
			name: "password as plain environment variable",
			environ: func(*testing.T) []string {
				return []string{"PENTMAX_DATABASE_APP_PASSWORD=" + validSecret}
			},
			mustNotLeak: validSecret,
			wantErr:     "cannot be passed as plain environment variables",
		},
		{
			name: "unknown variable",
			environ: func(t *testing.T) []string {
				return []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, validSecret), "PENTMAX_DEBUG=1"}
			},
			mustNotLeak: validSecret,
			wantErr:     "PENTMAX_DEBUG: unknown",
		},
		{
			name: "missing audit keys",
			environ: func(t *testing.T) []string {
				return []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, validSecret)}
			},
			mustNotLeak: validSecret,
			wantErr:     "PENTMAX_AUDIT_KEYS_FILE): is required",
		},
		{
			name: "short audit key",
			environ: func(t *testing.T) []string {
				return []string{
					"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, validSecret),
					"PENTMAX_AUDIT_KEYS_FILE=" + secretFile(t, validAuditKey+"\n"+validSecret),
				}
			},
			mustNotLeak: validSecret,
			wantErr:     "at least 32 characters",
		},
		{
			name: "missing storage keys",
			environ: func(t *testing.T) []string {
				return []string{
					"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, validSecret),
					"PENTMAX_AUDIT_KEYS_FILE=" + secretFile(t, validAuditKey+"\n"),
				}
			},
			mustNotLeak: validSecret,
			wantErr:     "PENTMAX_STORAGE_KEYS_FILE): is required",
		},
		{
			name: "short storage key",
			environ: func(t *testing.T) []string {
				return []string{
					"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, validSecret),
					"PENTMAX_AUDIT_KEYS_FILE=" + secretFile(t, validAuditKey+"\n"),
					"PENTMAX_STORAGE_KEYS_FILE=" + secretFile(t, validStorageKey+"\nAAAAAAAAAAAAAAAAAAAAAA\n"),
				}
			},
			mustNotLeak: validStorageKey,
			wantErr:     "storage.keys",
		},
		{
			name: "invalid value next to valid secret",
			environ: func(t *testing.T) []string {
				return []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, validSecret), "PENTMAX_LOG_LEVEL=chatty"}
			},
			mustNotLeak: validSecret,
			wantErr:     "log.level",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := runCmd(t, t.Context(), tt.environ(t), "serve")
			if code != exitConfig {
				t.Errorf("exit code = %d, want %d", code, exitConfig)
			}
			if !strings.Contains(stderr, "refusing to start") || !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantErr)
			}
			if strings.Contains(stdout, "server started") {
				t.Error("server started despite invalid configuration")
			}
			if tt.mustNotLeak != "" && (strings.Contains(stdout, tt.mustNotLeak) || strings.Contains(stderr, tt.mustNotLeak)) {
				t.Error("secret value leaked into output")
			}
		})
	}
}

// closedPort returns a local TCP port that nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// TestServeRefusesWhenDatabaseUnavailable: with a valid configuration but no
// reachable database, serve must not start listening. The successful start
// is covered by the integration tests (real MySQL).
func TestServeRefusesWhenDatabaseUnavailable(t *testing.T) {
	t.Parallel()

	environ := []string{
		"PENTMAX_SERVER_LISTEN_ADDRESS=127.0.0.1:0",
		"PENTMAX_DATABASE_HOST=127.0.0.1",
		"PENTMAX_DATABASE_PORT=" + closedPort(t),
		"PENTMAX_DATABASE_CONNECT_TIMEOUT=2s",
		"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + secretFile(t, validSecret+"\n"),
		"PENTMAX_AUDIT_KEYS_FILE=" + secretFile(t, validAuditKey+"\n"),
		"PENTMAX_STORAGE_KEYS_FILE=" + secretFile(t, validStorageKey+"\n"),
		"PENTMAX_STORAGE_PATH=" + t.TempDir(),
		"PENTMAX_MFA_KEYS_FILE=" + secretFile(t, validStorageKey+"\n"),
		"PENTMAX_VAULT_KEYS_FILE=" + secretFile(t, validStorageKey+"\n"),
		"PENTMAX_MFA_WEBAUTHN_RP_ID=localhost",
		"PENTMAX_MFA_WEBAUTHN_ORIGINS=http://localhost:8080",
	}

	code, stdout, stderr := runCmd(t, t.Context(), environ, "serve")
	if code != exitError {
		t.Fatalf("exit code = %d, want %d (stderr: %s)", code, exitError, stderr)
	}
	for _, want := range []string{`"msg":"starting pentmax"`, `"msg":"database unavailable, refusing to start"`} {
		if !strings.Contains(stdout, want) {
			t.Errorf("log output missing %s:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "server started") {
		t.Error("server started without a database")
	}
	if strings.Contains(stdout, validSecret) || strings.Contains(stderr, validSecret) {
		t.Error("secret value leaked into output")
	}
}

func TestServeConfigFlagOverridesEnv(t *testing.T) {
	t.Parallel()

	code, _, stderr := runCmd(t, t.Context(),
		[]string{"PENTMAX_CONFIG=" + filepath.Join(t.TempDir(), "from-env.yaml")},
		"serve", "-config", filepath.Join(t.TempDir(), "from-flag.yaml"))
	if code != exitConfig || !strings.Contains(stderr, "from-flag.yaml") || strings.Contains(stderr, "from-env.yaml") {
		t.Errorf("code=%d stderr=%q; want the -config flag to take precedence", code, stderr)
	}
}

func TestLookupEnv(t *testing.T) {
	t.Parallel()

	environ := []string{"A=1", "B=x=y", "A=2", "MALFORMED"}
	if got := lookupEnv(environ, "A"); got != "2" {
		t.Errorf("lookupEnv(A) = %q, want last value 2", got)
	}
	if got := lookupEnv(environ, "B"); got != "x=y" {
		t.Errorf("lookupEnv(B) = %q", got)
	}
	if got := lookupEnv(environ, "C"); got != "" {
		t.Errorf("lookupEnv(C) = %q", got)
	}
}
