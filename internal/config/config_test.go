package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"go.yaml.in/yaml/v3"
)

// Random-looking values that pass validation. They are test fixtures, not
// real credentials.
const (
	testAppSecret     = "Qm9vdHN0cmFwVGVzdEFwcEtleQ1x7"               //nolint:gosec // G101: test fixture. gitleaks:allow
	testMigrateSecret = "dGVzdE1pZ3JhdGlvbktleTk4NzZ3Zg"              //nolint:gosec // G101: test fixture. gitleaks:allow
	testAuditKey      = "QXVkaXRDaGFpbktleUZpeHR1cmU5MzQxNzJ6cVdrTg"  // Test fixture. gitleaks:allow
	testAuditKeyOld   = "T2xkZXJBdWRpdEtleUZpeHR1cmU1ODI2MTRtUnBYYg"  // Test fixture. gitleaks:allow
	testStorageKey    = "l9znI__naqc7i5fvKEt4s_nDC90eaavWJ3O8-A9uz5k" // Test fixture. gitleaks:allow
	testStorageKeyOld = "iu26BO26ZxGaLZXBYASrROCKdfPoECXzYmabjh1UYeo" // Test fixture. gitleaks:allow
	testMFAKey        = "Xq3vN8bR2kLm7pTz0aWc5yHd9uJf4sGe1iOn6xBtQ0E" // Test fixture. gitleaks:allow
	testVaultKey      = "2vyLzwT5uzWPnnC06zteFah2AEsLebM6ctyAB1Gk1GU" // Test fixture. gitleaks:allow
	testS3Secret      = "Wm4rTq8Lx2Vb7Nc5Hy3Kd9Pf6Gs1Ja0Ue"           //nolint:gosec // G101: test fixture. gitleaks:allow
	// canary must never appear in any formatted, logged or encoded output.
	canary = "CANARY-7f3c9e2a51d84b06"
)

// writeFile writes content to a new file in a per-test directory.
func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustLoad(t *testing.T, src Source) Config {
	t.Helper()
	cfg, err := Load(src)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	return cfg
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()

	cfg := mustLoad(t, Source{})
	if cfg.Retention.EvidenceDays != 180 || cfg.Retention.DryRun {
		t.Errorf("default retention = %+v, want 180 days without dry run", cfg.Retention)
	}
	if cfg != Default() {
		t.Errorf("Load with no sources differs from Default()")
	}
}

func TestLoadPrecedence(t *testing.T) {
	t.Parallel()

	file := writeFile(t, "c.yaml", "server:\n  listen_address: \":9000\"\n  read_timeout: 45s\nlog:\n  level: debug\n")
	cfg := mustLoad(t, Source{
		File:    file,
		Environ: []string{"PENTMAX_LOG_LEVEL=warn", "PATH=/usr/bin", "OTHER_PENTMAX_X=1"},
	})

	if got := cfg.Server.ListenAddress; got != ":9000" {
		t.Errorf("listen_address = %q, want file value :9000", got)
	}
	if got := cfg.Server.ReadTimeout; got != 45*time.Second {
		t.Errorf("read_timeout = %s, want 45s", got)
	}
	if got := cfg.Log.Level; got != "warn" {
		t.Errorf("log.level = %q, want env value warn", got)
	}
	if got := cfg.Server.WriteTimeout; got != Default().Server.WriteTimeout {
		t.Errorf("write_timeout = %s, want default", got)
	}
}

// TestRetentionDryRun: the dry run of the retention purge is set
// in the file or the environment.
func TestRetentionDryRun(t *testing.T) {
	t.Parallel()
	if cfg := mustLoad(t, Source{Environ: []string{"PENTMAX_RETENTION_DRY_RUN=true"}}); !cfg.Retention.DryRun {
		t.Error("PENTMAX_RETENTION_DRY_RUN=true ignored")
	}
	if cfg := mustLoad(t, Source{File: writeFile(t, "c.yaml", "retention:\n  dry_run: true\n")}); !cfg.Retention.DryRun || cfg.Retention.EvidenceDays != 180 {
		t.Errorf("retention from file = %+v", cfg.Retention)
	}
}

// TestMinFreePercent: the disk warning threshold defaults to 10
// and can be turned off with an explicit 0.
func TestMinFreePercent(t *testing.T) {
	t.Parallel()
	if cfg := mustLoad(t, Source{}); cfg.Monitoring.MinFreePercent != 10 {
		t.Errorf("default = %d", cfg.Monitoring.MinFreePercent)
	}
	if cfg := mustLoad(t, Source{Environ: []string{"PENTMAX_AUTH_TEMPORARY_PASSWORD_TTL=0"}}); cfg.Auth.TemporaryPasswordTTL != 0 {
		t.Error("PENTMAX_AUTH_TEMPORARY_PASSWORD_TTL=0 ignored")
	}
	if cfg := mustLoad(t, Source{Environ: []string{"PENTMAX_MONITORING_MIN_FREE_PERCENT=0"}}); cfg.Monitoring.MinFreePercent != 0 {
		t.Errorf("explicit 0 = %d", cfg.Monitoring.MinFreePercent)
	}
	if cfg := mustLoad(t, Source{File: writeFile(t, "c.yaml", "monitoring:\n  min_free_percent: 20\n")}); cfg.Monitoring.MinFreePercent != 20 {
		t.Errorf("from file = %d", cfg.Monitoring.MinFreePercent)
	}
}

func TestEvidenceDaysExplicitZero(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		src  func(t *testing.T) Source
		want int
	}{
		{
			name: "absent keeps default",
			src:  func(t *testing.T) Source { return Source{File: writeFile(t, "c.yaml", "log:\n  level: info\n")} },
			want: 180,
		},
		{
			name: "explicit zero in file",
			src: func(t *testing.T) Source {
				return Source{File: writeFile(t, "c.yaml", "retention:\n  evidence_days: 0\n")}
			},
			want: 0,
		},
		{
			name: "explicit zero in environment",
			src:  func(*testing.T) Source { return Source{Environ: []string{"PENTMAX_RETENTION_EVIDENCE_DAYS=0"}} },
			want: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := mustLoad(t, tt.src(t))
			if cfg.Retention.EvidenceDays != tt.want {
				t.Errorf("evidence_days = %d, want %d", cfg.Retention.EvidenceDays, tt.want)
			}
		})
	}
}

func TestLoadRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		src     func(t *testing.T) Source
		wantErr string
	}{
		{
			name: "unknown yaml key (typo)",
			src: func(t *testing.T) Source {
				return Source{File: writeFile(t, "c.yaml", "retention:\n  evidense_days: 30\n")}
			},
			wantErr: "evidense_days",
		},
		{
			name: "secret in yaml file",
			src: func(t *testing.T) Source {
				return Source{File: writeFile(t, "c.yaml", "database:\n  app_password: "+testAppSecret+"\n")}
			},
			wantErr: "must not be stored in the configuration file",
		},
		{
			name: "multiple yaml documents",
			src: func(t *testing.T) Source {
				return Source{File: writeFile(t, "c.yaml", "log:\n  level: info\n---\nlog:\n  level: debug\n")}
			},
			wantErr: "multiple YAML documents",
		},
		{
			name:    "missing config file",
			src:     func(t *testing.T) Source { return Source{File: filepath.Join(t.TempDir(), "nope.yaml")} },
			wantErr: "reading configuration file",
		},
		{
			name: "oversized config file",
			src: func(t *testing.T) Source {
				return Source{File: writeFile(t, "c.yaml", "# "+strings.Repeat("x", maxConfigFileBytes)+"\n")}
			},
			wantErr: "exceeds the maximum size",
		},
		{
			name:    "unknown PENTMAX variable",
			src:     func(*testing.T) Source { return Source{Environ: []string{"PENTMAX_LOG_LVL=debug"}} },
			wantErr: "PENTMAX_LOG_LVL: unknown configuration environment variable",
		},
		{
			name:    "lower-case PENTMAX variable is not silently ignored",
			src:     func(*testing.T) Source { return Source{Environ: []string{"pentmax_log_level=debug"}} },
			wantErr: "unknown configuration environment variable",
		},
		{
			name: "secret as plain environment variable",
			src: func(*testing.T) Source {
				return Source{Environ: []string{"PENTMAX_DATABASE_APP_PASSWORD=" + testAppSecret}}
			},
			wantErr: "set PENTMAX_DATABASE_APP_PASSWORD_FILE",
		},
		{
			name:    "invalid duration",
			src:     func(*testing.T) Source { return Source{Environ: []string{"PENTMAX_SERVER_READ_TIMEOUT=soon"}} },
			wantErr: "invalid duration",
		},
		{
			name:    "invalid integer",
			src:     func(*testing.T) Source { return Source{Environ: []string{"PENTMAX_DATABASE_PORT=33o6"}} },
			wantErr: "invalid integer",
		},
		{
			name: "missing secret file",
			src: func(t *testing.T) Source {
				return Source{Environ: []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + filepath.Join(t.TempDir(), "nope")}}
			},
			wantErr: "reading secret file",
		},
		{
			name: "empty secret file",
			src: func(t *testing.T) Source {
				return Source{Environ: []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + writeFile(t, "s", "\n")}}
			},
			wantErr: "is empty",
		},
		{
			name: "oversized secret file",
			src: func(t *testing.T) Source {
				p := writeFile(t, "s", strings.Repeat("a", maxSecretFileBytes+1))
				return Source{Environ: []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + p}}
			},
			wantErr: "exceeds the maximum size",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Load(tt.src(t))
			if err == nil {
				t.Fatalf("Load() succeeded, want error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Load() error = %q, want it to contain %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), testAppSecret) {
				t.Errorf("error message leaks the secret value: %q", err)
			}
		})
	}
}

func TestLoadReportsAllEnvErrors(t *testing.T) {
	t.Parallel()

	_, err := Load(Source{Environ: []string{"PENTMAX_A=1", "PENTMAX_B=2"}})
	if err == nil || !strings.Contains(err.Error(), "PENTMAX_A") || !strings.Contains(err.Error(), "PENTMAX_B") {
		t.Errorf("want both unknown variables reported, got %v", err)
	}
}

func TestSecretFile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
	}{
		{name: "no trailing newline", content: testAppSecret},
		{name: "LF", content: testAppSecret + "\n"},
		{name: "CRLF", content: testAppSecret + "\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := writeFile(t, "s", tt.content)
			cfg := mustLoad(t, Source{Environ: []string{"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + p}})
			if got := cfg.Database.AppPassword.Reveal(); got != testAppSecret {
				t.Errorf("secret = %q, want %q", got, testAppSecret)
			}
		})
	}
}

// validConfig returns a configuration that passes validation for both
// purposes.
func validConfig() Config {
	cfg := Default()
	cfg.Database.AppPassword = NewSecret(testAppSecret)
	cfg.Database.MigratePassword = NewSecret(testMigrateSecret)
	cfg.Audit.Keys = NewSecret(testAuditKey)
	cfg.Storage.Keys = NewSecret(testStorageKey)
	cfg.MFA.Keys = NewSecret(testMFAKey)
	cfg.Vault.Keys = NewSecret(testVaultKey)
	cfg.MFA.WebAuthnRPID = "pentmax.example.test"
	cfg.MFA.WebAuthnOrigins = "https://pentmax.example.test"
	return cfg
}

func TestVaultConfig(t *testing.T) {
	t.Parallel()

	if keys, err := VaultKeys(NewSecret(testStorageKeyOld + "\n" + testVaultKey)); err != nil || len(keys) != 2 {
		t.Fatalf("VaultKeys = %d keys, %v", len(keys), err)
	}
	if _, err := VaultKeys(NewSecret(testAuditKey)); err == nil || !strings.Contains(err.Error(), "vault.keys (PENTMAX_VAULT_KEYS_FILE)") {
		t.Errorf("VaultKeys(passphrase) = %v", err)
	}
	cfg := validConfig()
	cfg.Vault = Vault{}
	if err := cfg.Validate(PurposeServe); err == nil || !strings.Contains(err.Error(), "PENTMAX_VAULT_KEYS_FILE): is required") {
		t.Errorf("serve without vault keys: %v", err)
	}
	for _, p := range []Purpose{PurposeMigrate, PurposeAdmin} {
		if err := cfg.Validate(p); err != nil {
			t.Errorf("purpose %d must not require vault keys: %v", p, err)
		}
	}
}

func TestMFAConfig(t *testing.T) {
	t.Parallel()

	if keys, err := MFAKeys(NewSecret(testStorageKeyOld + "\n" + testMFAKey)); err != nil || len(keys) != 2 {
		t.Fatalf("MFAKeys = %d keys, %v", len(keys), err)
	}
	if _, err := MFAKeys(NewSecret(testAuditKey)); err == nil || !strings.Contains(err.Error(), "mfa.keys (PENTMAX_MFA_KEYS_FILE)") {
		t.Errorf("MFAKeys(passphrase) = %v", err)
	}

	cfg := validConfig()
	cfg.MFA = MFA{Issuer: "Pentmax"}
	err := cfg.Validate(PurposeServe)
	for _, want := range []string{"PENTMAX_MFA_KEYS_FILE): is required", "PENTMAX_MFA_WEBAUTHN_RP_ID"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("serve without MFA settings: %v, want %q", err, want)
		}
	}
	for _, p := range []Purpose{PurposeMigrate, PurposeAdmin} {
		if err := cfg.Validate(p); err != nil {
			t.Errorf("purpose %d must not require MFA settings: %v", p, err)
		}
	}

	for _, tt := range []struct {
		name   string
		mutate func(*MFA)
		want   string
	}{
		{"ip rp id", func(m *MFA) { m.WebAuthnRPID = "127.0.0.1" }, "mfa.webauthn_rp_id"},
		{"rp id with port", func(m *MFA) { m.WebAuthnRPID = "pentmax.example.test:443" }, "mfa.webauthn_rp_id"},
		{"upper-case rp id", func(m *MFA) { m.WebAuthnRPID = "Pentmax.example.test" }, "mfa.webauthn_rp_id"},
		{"no origins", func(m *MFA) { m.WebAuthnOrigins = " , " }, "at least one origin"},
		{"http origin", func(m *MFA) { m.WebAuthnOrigins = "http://pentmax.example.test" }, "must use https"},
		{"foreign origin", func(m *MFA) { m.WebAuthnOrigins = "https://evil.test" }, "not on the relying party ID"},
		{"suffix trick", func(m *MFA) { m.WebAuthnOrigins = "https://xpentmax.example.test" }, "not on the relying party ID"},
		{"origin with path", func(m *MFA) { m.WebAuthnOrigins = "https://pentmax.example.test/app" }, "is not an origin"},
		{"duplicate after normalization", func(m *MFA) {
			m.WebAuthnOrigins = "https://pentmax.example.test, https://PENTMAX.example.test:443"
		}, "listed twice"},
		{"colon in issuer", func(m *MFA) { m.Issuer = "Acme: Pentmax" }, "mfa.issuer"},
		{"empty issuer", func(m *MFA) { m.Issuer = "" }, "mfa.issuer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := validConfig()
			tt.mutate(&c.MFA)
			if err := c.Validate(PurposeServe); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate = %v, want %q", err, tt.want)
			}
		})
	}

	got, err := ParseWebAuthnOrigins("pentmax.example.test",
		"https://pentmax.example.test:443, https://portal.pentmax.example.test:8443,http://localhost:5173")
	if err == nil {
		t.Errorf("http origin on a non-localhost RP ID accepted: %v", got)
	}
	got, err = ParseWebAuthnOrigins("localhost", "http://localhost:5173, https://localhost:18443, http://localhost:80")
	want := []string{"http://localhost:5173", "https://localhost:18443", "http://localhost"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("ParseWebAuthnOrigins(localhost) = %v, %v; want %v", got, err, want)
	}
	got, err = ParseWebAuthnOrigins("example.test", "https://pentmax.example.test:443, https://portal.example.test:8443")
	want = []string{"https://pentmax.example.test", "https://portal.example.test:8443"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("ParseWebAuthnOrigins(subdomains) = %v, %v; want %v", got, err, want)
	}
}

func TestTokensConfig(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	if cfg.Tokens.DefaultLifetime != 30*24*time.Hour || cfg.Tokens.MaxLifetime != 90*24*time.Hour || cfg.Tokens.MaxPerUser != 20 {
		t.Fatalf("defaults = %+v", cfg.Tokens)
	}
	cfg.Tokens.MaxLifetime, cfg.Tokens.DefaultLifetime = 365*24*time.Hour, 24*time.Hour
	if err := cfg.Validate(PurposeServe); err != nil {
		t.Fatalf("a year and a day: %v", err)
	}
	for _, tt := range []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"max over a year", func(c *Config) { c.Tokens.MaxLifetime = 366 * 24 * time.Hour }, "tokens.max_lifetime"},
		{"max zero", func(c *Config) { c.Tokens.MaxLifetime = 0 }, "tokens.max_lifetime"},
		{"max not whole days", func(c *Config) { c.Tokens.MaxLifetime = 90*24*time.Hour + time.Hour }, "whole number of days"},
		{"default not whole days", func(c *Config) { c.Tokens.DefaultLifetime = 36 * time.Hour }, "whole number of days"},
		{"default under a day", func(c *Config) { c.Tokens.DefaultLifetime = time.Hour }, "tokens.default_lifetime"},
		{"default over max", func(c *Config) { c.Tokens.DefaultLifetime = 91 * 24 * time.Hour }, "must not be longer than tokens.max_lifetime"},
		{"no tokens per user", func(c *Config) { c.Tokens.MaxPerUser = 0 }, "tokens.max_per_user"},
		{"too many per user", func(c *Config) { c.Tokens.MaxPerUser = 101 }, "tokens.max_per_user"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := validConfig()
			tt.mutate(&c)
			if err := c.Validate(PurposeServe); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestPortalConfig(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	if cfg.Portal.InvitationTTL != 72*time.Hour || cfg.Portal.URL != "" || cfg.Portal.RateLimit != 60 || cfg.Portal.RateWindow != 10*time.Minute {
		t.Fatalf("defaults = %+v", cfg.Portal)
	}
	if cfg.Search.RateLimit != 30 || cfg.Search.RateWindow != time.Minute {
		t.Fatalf("search defaults = %+v", cfg.Search)
	}
	cfg.MFA.WebAuthnOrigins = "https://pentmax.example.test, https://portal.pentmax.example.test"
	cfg.Portal.URL = "https://portal.pentmax.example.test:443/"
	if err := cfg.Validate(PurposeServe); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	if got, err := PortalOrigin(cfg.Portal.URL, &cfg.MFA); err != nil || got != "https://portal.pentmax.example.test" {
		t.Errorf("PortalOrigin = %q, %v", got, err)
	}

	for _, tt := range []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"not a webauthn origin", func(c *Config) { c.Portal.URL = "https://other.pentmax.example.test" }, "not one of mfa.webauthn_origins"},
		{"foreign host", func(c *Config) { c.Portal.URL = "https://evil.test" }, "portal.url"},
		{"with path", func(c *Config) { c.Portal.URL = "https://pentmax.example.test/portal" }, "portal.url"},
		{"two origins", func(c *Config) { c.Portal.URL = "https://pentmax.example.test,https://pentmax.example.test" }, "one origin"},
		{"without webauthn", func(c *Config) {
			c.MFA.WebAuthnRPID, c.MFA.WebAuthnOrigins = "", ""
			c.Portal.URL = "https://pentmax.example.test"
		}, "needs mfa.webauthn_rp_id"},
		{"ttl too short", func(c *Config) { c.Portal.InvitationTTL = time.Minute }, "portal.invitation_ttl"},
		{"ttl too long", func(c *Config) { c.Portal.InvitationTTL = 30 * 24 * time.Hour }, "portal.invitation_ttl"},
		{"rate zero", func(c *Config) { c.Portal.RateLimit = 0 }, "portal.rate_limit"},
		{"rate window zero", func(c *Config) { c.Portal.RateWindow = 0 }, "portal.rate_window"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := validConfig()
			tt.mutate(&c)
			if err := c.Validate(PurposeServe); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate = %v, want %q", err, tt.want)
			}
		})
	}
}

// validS3Config is validConfig with the S3 backend.
func validS3Config() Config {
	cfg := validConfig()
	cfg.Storage.Backend = StorageS3
	cfg.Storage.S3 = StorageS3Config{
		Endpoint: "https://s3.internal.test:9000", Region: "us-east-1", Bucket: "pentmax-files", Prefix: "prod/",
		PathStyle: true, AccessKeyID: "pentmax-app", SecretAccessKey: NewSecret(testS3Secret),
	}
	return cfg
}

func TestStorageKeys(t *testing.T) {
	t.Parallel()

	keys, err := StorageKeys(NewSecret(testStorageKeyOld + "\r\n" + testStorageKey + "="))
	if err != nil || len(keys) != 2 || len(keys[0]) != StorageKeyBytes || len(keys[1]) != StorageKeyBytes {
		t.Fatalf("StorageKeys = %d keys, %v", len(keys), err)
	}

	tests := []struct {
		name, value, wantErr string
	}{
		{"missing", "", "is required"},
		{"not base64", strings.Repeat("!", 43), "line 1 must be 32 random bytes"},
		{"too short", testStorageKey[:40], "line 1 must be 32 random bytes"},
		{"audit-style passphrase", testAuditKey, "line 1 must be 32 random bytes"},
		{"empty line", testStorageKeyOld + "\n\n" + testStorageKey, "line 2 is empty"},
		{"duplicate", testStorageKey + "\n" + testStorageKey, "line 2 is a duplicate"},
		{"low variety", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "too little variety"},
		{"too many", strings.TrimSuffix(strings.Repeat(testStorageKey+"\n", 17), "\n"), "at most 16 keys"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := StorageKeys(NewSecret(tt.value))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("StorageKeys(%s) = %v, want %q", tt.name, err, tt.wantErr)
			}
			if tt.value != "" && strings.Contains(err.Error(), tt.value) {
				t.Errorf("error leaks key material: %v", err)
			}
		})
	}
}

func TestStorageConfig(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	cfg.Storage.Keys = Secret{}
	if err := cfg.Validate(PurposeServe); err == nil || !strings.Contains(err.Error(), "PENTMAX_STORAGE_KEYS_FILE): is required") {
		t.Errorf("serve without storage keys: %v", err)
	}
	if err := cfg.Validate(PurposeMigrate); err != nil {
		t.Errorf("migrate must not require storage keys: %v", err)
	}
	if err := cfg.Validate(PurposeAdmin); err != nil {
		t.Errorf("admin/audit must not require storage keys: %v", err)
	}
	admin := validConfig()
	admin.Audit.Keys = Secret{}
	if err := admin.Validate(PurposeAdmin); err == nil || !strings.Contains(err.Error(), "PENTMAX_AUDIT_KEYS_FILE): is required") {
		t.Errorf("admin without audit keys: %v", err)
	}
	admin = validConfig()
	admin.Database.AppPassword = Secret{}
	if err := admin.Validate(PurposeAdmin); err == nil || !strings.Contains(err.Error(), "database.app_password") {
		t.Errorf("admin without the application password: %v", err)
	}

	s3 := validS3Config()
	if err := s3.Validate(PurposeServe); err != nil {
		t.Fatalf("valid S3 configuration rejected: %v", err)
	}
	s3.Storage.S3.Endpoint = ""
	if err := s3.Validate(PurposeServe); err != nil {
		t.Errorf("empty endpoint (AWS) rejected: %v", err)
	}
	s3.Storage.S3.Endpoint = "http://minio:9000"
	s3.Storage.S3.AllowHTTP = true
	if err := s3.Validate(PurposeServe); err != nil {
		t.Errorf("http endpoint with allow_http rejected: %v", err)
	}
	m := validS3Config()
	m.Storage.S3.SecretAccessKey = Secret{}
	if err := m.Validate(PurposeMigrate); err != nil {
		t.Errorf("migrate must not require the S3 secret: %v", err)
	}
}

func TestValidateRejectsInvalidStorage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{"unknown backend", func(c *Config) { c.Storage.Backend = "nfs" }, "storage.backend"},
		{"s3 http without opt-in", func(c *Config) { c.Storage.S3.Endpoint = "http://minio:9000" }, "storage.s3.allow_http"},
		{"s3 endpoint scheme", func(c *Config) { c.Storage.S3.Endpoint = "ftp://minio" }, "must use https"},
		{"s3 endpoint with path", func(c *Config) { c.Storage.S3.Endpoint = "https://minio/bucket" }, "storage.s3.endpoint"},
		{"s3 endpoint with credentials", func(c *Config) { c.Storage.S3.Endpoint = "https://u:p@minio" }, "storage.s3.endpoint"},
		{"s3 ca with http", func(c *Config) {
			c.Storage.S3.Endpoint = "http://minio:9000"
			c.Storage.S3.AllowHTTP = true
			c.Storage.S3.CAFile = "/run/ca.pem"
		}, "storage.s3.ca_file"},
		{"s3 region missing", func(c *Config) { c.Storage.S3.Region = "" }, "storage.s3.region"},
		{"s3 bucket upper case", func(c *Config) { c.Storage.S3.Bucket = "Pentmax" }, "storage.s3.bucket"},
		{"s3 bucket double dot", func(c *Config) { c.Storage.S3.Bucket = "pent..max" }, "storage.s3.bucket"},
		{"s3 prefix traversal", func(c *Config) { c.Storage.S3.Prefix = "../" }, "storage.s3.prefix"},
		{"s3 prefix without slash", func(c *Config) { c.Storage.S3.Prefix = "prod" }, "storage.s3.prefix"},
		{"s3 key id missing", func(c *Config) { c.Storage.S3.AccessKeyID = "" }, "storage.s3.access_key_id"},
		{"s3 secret missing", func(c *Config) { c.Storage.S3.SecretAccessKey = Secret{} }, "storage.s3.secret_access_key"},
		{"upload limit too small", func(c *Config) { c.Uploads.MaxBytes = 1000 }, "uploads.max_bytes"},
		{"upload limit too large", func(c *Config) { c.Uploads.MaxBytes = 2 << 30 }, "uploads.max_bytes"},
		{"upload timeout too short", func(c *Config) { c.Uploads.Timeout = time.Second }, "uploads.timeout"},
		{"import limit too small", func(c *Config) { c.Imports.MaxBytes = 1000 }, "imports.max_bytes"},
		{"import limit too large", func(c *Config) { c.Imports.MaxBytes = 1 << 30 }, "imports.max_bytes"},
		{"search rate zero", func(c *Config) { c.Search.RateLimit = 0 }, "search.rate_limit"},
		{"search rate window zero", func(c *Config) { c.Search.RateWindow = 0 }, "search.rate_window"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validS3Config()
			tt.mutate(&cfg)
			err := cfg.Validate(PurposeServe)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}

	vol := validConfig()
	vol.Storage.Path = " "
	if err := vol.Validate(PurposeServe); err == nil || !strings.Contains(err.Error(), "storage.path") {
		t.Errorf("blank volume path: %v", err)
	}
}

func TestAuditKeys(t *testing.T) {
	t.Parallel()

	keys, err := AuditKeys(NewSecret(testAuditKeyOld + "\r\n" + testAuditKey))
	if err != nil || len(keys) != 2 || keys[0].Reveal() != testAuditKeyOld || keys[1].Reveal() != testAuditKey {
		t.Fatalf("AuditKeys = %v, %v", keys, err)
	}

	tests := []struct {
		name, value, wantErr string
	}{
		{"missing", "", "is required"},
		{"short", "Zq8vLp2Wm5xR7tYk", "at least 32 characters"},
		{"empty line", testAuditKeyOld + "\n\n" + testAuditKey, "line 2 is empty"},
		{"duplicate", testAuditKey + "\n" + testAuditKey, "line 2 is a duplicate"},
		{"placeholder", "changeme-changeme-changeme-changeme-42", "placeholder"},
		{"low variety", strings.Repeat("ab", 20), "too little variety"},
		{"too many", strings.TrimSuffix(strings.Repeat(testAuditKey+"\n", 17), "\n"), "at most 16 keys"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := AuditKeys(NewSecret(tt.value))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("AuditKeys(%s) = %v, want %q", tt.name, err, tt.wantErr)
			}
			if tt.value != "" && strings.Contains(err.Error(), tt.value) {
				t.Errorf("error leaks key material: %v", err)
			}
		})
	}
}

func TestAuditKeysRequiredPerPurpose(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	cfg.Audit.Keys = Secret{}
	if err := cfg.Validate(PurposeServe); err == nil || !strings.Contains(err.Error(), "PENTMAX_AUDIT_KEYS_FILE): is required") {
		t.Errorf("serve without audit keys: %v", err)
	}
	if err := cfg.Validate(PurposeMigrate); err != nil {
		t.Errorf("migrate must not require audit keys: %v", err)
	}
	cfg.Audit.Forward = "syslog"
	if err := cfg.Validate(PurposeMigrate); err == nil || !strings.Contains(err.Error(), "audit.forward") {
		t.Errorf("invalid forward mode accepted: %v", err)
	}
}

func TestValidateAcceptsValidConfig(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	for _, p := range []Purpose{PurposeServe, PurposeMigrate} {
		if err := cfg.Validate(p); err != nil {
			t.Errorf("Validate(%d) = %v, want nil", p, err)
		}
	}

	cfg.Database.TLS = DatabaseTLSVerify
	cfg.Database.TLSCAFile = "/run/secrets/db_ca.pem"
	if err := cfg.Validate(PurposeServe); err != nil {
		t.Errorf("Validate() with TLS verify = %v, want nil", err)
	}
}

// testRendererSecret is a valid renderer token for tests.
const testRendererSecret = "Rk7#renderer-Token-q2X9vLm4Zp8W" //nolint:gosec // G101: test fixture. gitleaks:allow

func TestRendererPurpose(t *testing.T) {
	t.Parallel()

	cfg := Default() // no database or audit secrets
	if err := cfg.Validate(PurposeRenderer); err == nil || !strings.Contains(err.Error(), "PENTMAX_RENDERER_URL): is required") {
		t.Errorf("renderer check without url: %v", err)
	}
	cfg.Renderer.URL = "http://renderer:8090"
	cfg.Renderer.Token = NewSecret(testRendererSecret)
	if err := cfg.Validate(PurposeRenderer); err != nil {
		t.Errorf("renderer check needs only the renderer: %v", err)
	}
	// Optional for serve: without a url rendering is unavailable.
	cfg = validConfig()
	if err := cfg.Validate(PurposeServe); err != nil {
		t.Errorf("serve without renderer: %v", err)
	}
}

func TestValidateRequiredSecretsPerPurpose(t *testing.T) {
	t.Parallel()

	cfg := Default() // no secrets at all

	err := cfg.Validate(PurposeServe)
	if err == nil || !strings.Contains(err.Error(), "PENTMAX_DATABASE_APP_PASSWORD_FILE): is required") {
		t.Errorf("serve without app password: got %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "MIGRATE_PASSWORD") {
		t.Errorf("serve must not require the migrate password: %v", err)
	}

	err = cfg.Validate(PurposeMigrate)
	if err == nil || !strings.Contains(err.Error(), "PENTMAX_DATABASE_MIGRATE_PASSWORD_FILE): is required") {
		t.Errorf("migrate without migrate password: got %v", err)
	}
}

func TestValidateRejectsWeakSecrets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		value   string
		wantErr string
	}{
		{name: "too short", value: "Zx9#kq2LmP", wantErr: "at least 16 characters"},
		{name: "changeme", value: "changeme-changeme-123", wantErr: "placeholder"},
		{name: "CHANGE_ME upper case", value: "PLEASE_CHANGE_ME_NOW_42", wantErr: "placeholder"},
		{name: "contains password", value: "SuperPassword2026!xyz", wantErr: "placeholder"},
		{name: "angle bracket template", value: "<db-app-credential-here>", wantErr: "placeholder"},
		{name: "unexpanded variable", value: "${DB_APP_CREDENTIAL_VALUE}", wantErr: "placeholder"},
		{name: "template syntax", value: "{{ .Values.db.credential }}", wantErr: "placeholder"},
		{name: "project name", value: "Pentmax-2026-Credential!", wantErr: "placeholder"},
		{name: "low variety", value: "abababababababababab", wantErr: "too little variety"},
		{name: "embedded newline", value: "Qm9vdHN0cmFw\nVGVzdEFwcEtleQ", wantErr: "control characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validConfig()
			cfg.Database.AppPassword = NewSecret(tt.value)
			err := cfg.Validate(PurposeServe)
			if err == nil {
				t.Fatalf("Validate() accepted %q", tt.value)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate() = %q, want %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), tt.value) {
				t.Errorf("error message leaks the secret value: %q", err)
			}
		})
	}
}

func TestValidateRejectsInvalidValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{"listen address without port", func(c *Config) { c.Server.ListenAddress = "localhost" }, "server.listen_address"},
		{"listen port out of range", func(c *Config) { c.Server.ListenAddress = ":70000" }, "server.listen_address"},
		{"read header timeout zero", func(c *Config) { c.Server.ReadHeaderTimeout = 0 }, "server.read_header_timeout"},
		{"duration given as bare integer (ns)", func(c *Config) { c.Server.WriteTimeout = 60 }, "server.write_timeout"},
		{"read timeout shorter than header timeout", func(c *Config) {
			c.Server.ReadHeaderTimeout = 30 * time.Second
			c.Server.ReadTimeout = 10 * time.Second
		}, "must not be shorter"},
		{"max body too large", func(c *Config) { c.Server.MaxBodyBytes = 1 << 30 }, "server.max_body_bytes"},
		{"max header too small", func(c *Config) { c.Server.MaxHeaderBytes = 100 }, "server.max_header_bytes"},
		{"log level", func(c *Config) { c.Log.Level = "verbose" }, "log.level"},
		{"log format", func(c *Config) { c.Log.Format = "xml" }, "log.format"},
		{"db host with space", func(c *Config) { c.Database.Host = "my sql" }, "database.host"},
		{"db port zero", func(c *Config) { c.Database.Port = 0 }, "database.port"},
		{"db name injection", func(c *Config) { c.Database.Name = "pentmax;DROP" }, "database.name"},
		{"db user too long", func(c *Config) { c.Database.AppUser = strings.Repeat("u", 33) }, "database.app_user"},
		{"same db users", func(c *Config) { c.Database.MigrateUser = "PENTMAX_APP" }, "must differ from database.app_user"},
		{"same db passwords", func(c *Config) { c.Database.MigratePassword = NewSecret(testAppSecret) }, "must differ from database.app_password"},
		{"db tls mode", func(c *Config) { c.Database.TLS = "skip-verify" }, "database.tls"},
		{"db tls ca without verify", func(c *Config) { c.Database.TLSCAFile = "/run/ca.pem" }, "requires database.tls: verify"},
		{"db connect timeout zero", func(c *Config) { c.Database.ConnectTimeout = 0 }, "database.connect_timeout"},
		{"db max open zero", func(c *Config) { c.Database.MaxOpenConns = 0 }, "database.max_open_conns"},
		{"db max idle above open", func(c *Config) {
			c.Database.MaxOpenConns = 5
			c.Database.MaxIdleConns = 6
		}, "must not exceed database.max_open_conns"},
		{"db conn lifetime too long", func(c *Config) { c.Database.ConnMaxLifetime = 48 * time.Hour }, "database.conn_max_lifetime"},
		{"trusted proxy garbage", func(c *Config) { c.Server.TrustedProxies = "caddy" }, "server.trusted_proxies"},
		{"trusted proxy everything v4", func(c *Config) { c.Server.TrustedProxies = "10.0.0.1, 0.0.0.0/0" }, "would trust every address"},
		{"trusted proxy everything v6", func(c *Config) { c.Server.TrustedProxies = "::/0" }, "would trust every address"},
		{"trusted proxy zone", func(c *Config) { c.Server.TrustedProxies = "fe80::1%eth0" }, "server.trusted_proxies"},
		{"trusted proxy mapped v4", func(c *Config) { c.Server.TrustedProxies = "::ffff:10.0.0.1" }, "plain IPv4"},
		{"session idle too short", func(c *Config) { c.Session.IdleTimeout = 30 * time.Second }, "session.idle_timeout"},
		{"session absolute below idle", func(c *Config) {
			c.Session.IdleTimeout = 2 * time.Hour
			c.Session.AbsoluteTimeout = time.Hour
		}, "must not be shorter than session.idle_timeout"},
		{"session absolute too long", func(c *Config) { c.Session.AbsoluteTimeout = 31 * 24 * time.Hour }, "session.absolute_timeout"},
		{"login max failures too low", func(c *Config) { c.Auth.LoginMaxFailures = 1 }, "auth.login_max_failures"},
		{"lockout max below lockout", func(c *Config) {
			c.Auth.LoginLockout = 10 * time.Minute
			c.Auth.LoginLockoutMax = time.Minute
		}, "must not be shorter than auth.login_lockout"},
		{"login rate zero", func(c *Config) { c.Auth.LoginRateLimit = 0 }, "auth.login_rate_limit"},
		{"login rate window zero", func(c *Config) { c.Auth.LoginRateWindow = 0 }, "auth.login_rate_window"},
		{"temporary password too short", func(c *Config) { c.Auth.TemporaryPasswordTTL = time.Minute }, "auth.temporary_password_ttl"},
		{"temporary password too long", func(c *Config) { c.Auth.TemporaryPasswordTTL = 91 * 24 * time.Hour }, "auth.temporary_password_ttl"},
		{"temporary password negative", func(c *Config) { c.Auth.TemporaryPasswordTTL = -time.Hour }, "auth.temporary_password_ttl"},
		{"negative retention", func(c *Config) { c.Retention.EvidenceDays = -1 }, "retention.evidence_days"},
		{"excessive retention", func(c *Config) { c.Retention.EvidenceDays = 36501 }, "retention.evidence_days"},
		{"negative free space", func(c *Config) { c.Monitoring.MinFreePercent = -1 }, "monitoring.min_free_percent"},
		{"excessive free space", func(c *Config) { c.Monitoring.MinFreePercent = 51 }, "monitoring.min_free_percent"},
		{"unknown CVSS version", func(c *Config) { c.Findings.CVSSDefault = "3.0" }, "PENTMAX_FINDINGS_CVSS_DEFAULT"},
		{"empty CVSS version", func(c *Config) { c.Findings.CVSSDefault = "" }, "findings.cvss_default"},
		{"locales without en", func(c *Config) { c.Reports.Locales = "de, fr" }, "fallback language"},
		{"locales empty", func(c *Config) { c.Reports.Locales = "" }, "PENTMAX_REPORTS_LOCALES"},
		{"locale not canonical", func(c *Config) { c.Reports.Locales = "en, pt-br" }, "canonical"},
		{"locale with extension", func(c *Config) { c.Reports.Locales = "en, de-u-co-phonebk" }, "canonical"},
		{"locale deprecated code", func(c *Config) { c.Reports.Locales = "en, iw" }, "canonical"},
		{"locale undetermined", func(c *Config) { c.Reports.Locales = "en, und" }, "canonical"},
		{"locale twice", func(c *Config) { c.Reports.Locales = "en, de, de" }, "listed twice"},
		{"renderer url without token", func(c *Config) { c.Renderer.URL = "http://renderer:8090" }, "PENTMAX_RENDERER_TOKEN_FILE): is required"},
		{"renderer url scheme", func(c *Config) {
			c.Renderer.URL = "ftp://renderer:8090"
			c.Renderer.Token = NewSecret(testRendererSecret)
		}, "renderer.url"},
		{"renderer url with path", func(c *Config) {
			c.Renderer.URL = "http://renderer:8090/v1"
			c.Renderer.Token = NewSecret(testRendererSecret)
		}, "renderer.url"},
		{"renderer url with credentials", func(c *Config) {
			c.Renderer.URL = "http://user:pw@renderer:8090"
			c.Renderer.Token = NewSecret(testRendererSecret)
		}, "renderer.url"},
		{"renderer weak token", func(c *Config) {
			c.Renderer.URL = "http://renderer:8090"
			c.Renderer.Token = NewSecret("short")
		}, "renderer.token"},
		{"renderer timeout", func(c *Config) { c.Renderer.Timeout = time.Second }, "renderer.timeout"},
		{"renderer bundle limit", func(c *Config) { c.Renderer.MaxBundleBytes = 1 }, "renderer.max_bundle_bytes"},
		{"jobs workers", func(c *Config) { c.Jobs.Workers = 0 }, "PENTMAX_JOBS_WORKERS"},
		{"jobs retention", func(c *Config) { c.Jobs.Retention = time.Minute }, "jobs.retention"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validConfig()
			tt.mutate(&cfg)
			err := cfg.Validate(PurposeServe)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateReportsAllErrors(t *testing.T) {
	t.Parallel()

	cfg := Default()
	cfg.Log.Level = "loud"
	cfg.Database.Port = -1
	err := cfg.Validate(PurposeServe)
	for _, want := range []string{"log.level", "database.port", "database.app_password"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Validate() = %v, want it to mention %s", err, want)
		}
	}
}

func TestSecretNeverRendered(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	cfg.Database.AppPassword = NewSecret(canary)

	var outputs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		outputs = append(outputs,
			fmt.Sprintf(verb, cfg),
			fmt.Sprintf(verb, cfg.Database),
			fmt.Sprintf(verb, cfg.Database.AppPassword),
			fmt.Sprintf(verb, &cfg.Database.AppPassword),
		)
	}

	j, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, string(j))

	y, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, string(y))

	var logBuf bytes.Buffer
	jsonLog := slog.New(slog.NewJSONHandler(&logBuf, nil))
	jsonLog.Info("cfg", "config", cfg, "secret", cfg.Database.AppPassword)
	textLog := slog.New(slog.NewTextHandler(&logBuf, nil))
	textLog.Info("cfg", "config", cfg, "secret", cfg.Database.AppPassword)
	outputs = append(outputs, logBuf.String())

	for _, out := range outputs {
		if strings.Contains(out, canary) {
			t.Fatalf("secret leaked in output: %s", out)
		}
	}
	if cfg.Database.AppPassword.Reveal() != canary {
		t.Error("Reveal() must return the original value")
	}
}

func TestKeysEnvNamesUnique(t *testing.T) {
	t.Parallel()

	seen := make(map[string]string)
	for _, k := range Keys() {
		if other, dup := seen[k.Env]; dup {
			t.Errorf("environment variable %s maps to both %s and %s", k.Env, other, k.Path)
		}
		seen[k.Env] = k.Path
		if k.Env == EnvConfigFile {
			t.Errorf("key %s collides with %s", k.Path, EnvConfigFile)
		}
	}
}

// TestExampleConfig keeps deploy/config/pentmax.example.yaml in sync: it must
// load strictly, equal the defaults, and mention every key.
func TestExampleConfig(t *testing.T) {
	t.Parallel()

	const path = "../../deploy/config/pentmax.example.yaml"
	cfg, err := Load(Source{File: path})
	if err != nil {
		t.Fatalf("example config does not load: %v", err)
	}
	if cfg != Default() {
		t.Errorf("example config values differ from Default()")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range Keys() {
		if !bytes.Contains(raw, []byte(k.Env)) {
			t.Errorf("example config does not document %s (%s)", k.Path, k.Env)
		}
	}
}

func TestParseTrustedProxies(t *testing.T) {
	t.Parallel()

	got, err := ParseTrustedProxies(" 10.0.0.1 , 172.30.0.0/16,,2001:db8::/32, 192.168.1.7/24 ")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.1/32", "172.30.0.0/16", "2001:db8::/32", "192.168.1.0/24"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("entry %d = %s, want %s", i, got[i], want[i])
		}
	}
	if none, err := ParseTrustedProxies(""); err != nil || len(none) != 0 {
		t.Errorf("empty list = %v, %v; want none", none, err)
	}
	if _, err := ParseTrustedProxies(strings.Repeat("10.0.0.1,", maxTrustedProxies+1)); err == nil {
		t.Error("overlong list accepted")
	}
}

func TestParseLocales(t *testing.T) {
	t.Parallel()

	got, err := ParseLocales(" de ,en,, pt-BR, zh-Hant-TW, es-419 ")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"de", "en", "pt-BR", "zh-Hant-TW", "es-419"}; !slices.Equal(got, want) {
		t.Errorf("ParseLocales = %v, want %v", got, want)
	}
	many := "en"
	for i := range MaxLocales {
		many += ",x" + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	if _, err := ParseLocales(many); err == nil {
		t.Error("overlong list accepted")
	}
	for _, s := range []string{"EN", "en-us", "en_US", "en-Latn-US-x-pm", "e", "english"} {
		if ValidLocale(s) {
			t.Errorf("ValidLocale(%q) = true", s)
		}
	}
}

func TestEnvName(t *testing.T) {
	t.Parallel()

	if got := EnvName("database.app_password", true); got != "PENTMAX_DATABASE_APP_PASSWORD_FILE" {
		t.Errorf("EnvName secret = %s", got)
	}
	if got := EnvName("server.listen_address", false); got != "PENTMAX_SERVER_LISTEN_ADDRESS" {
		t.Errorf("EnvName = %s", got)
	}
}

func TestSecretUnmarshalYAMLError(t *testing.T) {
	t.Parallel()

	var s Secret
	if err := yaml.Unmarshal([]byte("x"), &s); !errors.Is(err, errSecretInFile) {
		t.Errorf("Unmarshal secret = %v, want errSecretInFile", err)
	}
}

func TestBackupConfig(t *testing.T) {
	t.Parallel()

	x, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	second, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: the test shows that X25519 keys are refused.
	if err != nil {
		t.Fatal(err)
	}
	both := x.Recipient().String() + ",\n " + second.Recipient().String()
	if rs, err := BackupRecipients(both); err != nil || len(rs) != 2 {
		t.Fatalf("BackupRecipients(two keys) = %d, %v", len(rs), err)
	}
	for name, bad := range map[string]string{
		"empty":      " , ",
		"duplicate":  x.Recipient().String() + " " + x.Recipient().String(),
		"identity":   x.String(),
		"x25519":     legacy.Recipient().String(),
		"mixed":      x.Recipient().String() + "," + legacy.Recipient().String(),
		"not a key":  "age1notakey",
		"ssh key":    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		"too many":   strings.Repeat(x.Recipient().String()+"x ", MaxBackupRecipients+1),
		"passphrase": "correct horse battery staple",
	} {
		if _, err := BackupRecipients(bad); err == nil || !strings.Contains(err.Error(), "backup.recipients") {
			t.Errorf("%s: BackupRecipients = %v", name, err)
		}
	}
	if _, err := BackupRecipients(x.String()); err != nil && strings.Contains(err.Error(), "AGE-SECRET-KEY") {
		t.Errorf("an identity is echoed in the error: %v", err)
	}

	// backup create: the application account, the audit keys and the
	// recipients; no storage, MFA or vault keys (blobs are copied encrypted).
	cfg := validConfig()
	cfg.Storage.Keys, cfg.MFA.Keys, cfg.Vault.Keys = Secret{}, Secret{}, Secret{}
	cfg.MFA.WebAuthnRPID, cfg.MFA.WebAuthnOrigins = "", ""
	if err := cfg.Validate(PurposeBackup); err == nil || !strings.Contains(err.Error(), "backup.recipients (PENTMAX_BACKUP_RECIPIENTS): is required") {
		t.Errorf("backup without recipients: %v", err)
	}
	cfg.Backup.Recipients = x.Recipient().String()
	if err := cfg.Validate(PurposeBackup); err != nil {
		t.Errorf("backup with recipients: %v", err)
	}
	noApp := cfg
	noApp.Database.AppPassword = Secret{}
	if err := noApp.Validate(PurposeBackup); err == nil || !strings.Contains(err.Error(), "database.app_password") {
		t.Errorf("backup without the app password: %v", err)
	}

	// backup restore: the migration account and every key ring.
	restore := validConfig()
	restore.Database.AppPassword = Secret{}
	restore.MFA.WebAuthnRPID, restore.MFA.WebAuthnOrigins = "", ""
	restore.Database.MigratePassword = NewSecret("Mg7#restore-Pass-k3Q8vLz2Xw5T")
	if err := restore.Validate(PurposeRestore); err != nil {
		t.Errorf("restore: %v", err)
	}
	for name, drop := range map[string]func(c *Config){
		"PENTMAX_DATABASE_MIGRATE_PASSWORD_FILE": func(c *Config) { c.Database.MigratePassword = Secret{} },
		"PENTMAX_STORAGE_KEYS_FILE":              func(c *Config) { c.Storage.Keys = Secret{} },
		"PENTMAX_MFA_KEYS_FILE":                  func(c *Config) { c.MFA.Keys = Secret{} },
		"PENTMAX_VAULT_KEYS_FILE":                func(c *Config) { c.Vault.Keys = Secret{} },
		"PENTMAX_AUDIT_KEYS_FILE":                func(c *Config) { c.Audit.Keys = Secret{} },
	} {
		c := restore
		drop(&c)
		if err := c.Validate(PurposeRestore); err == nil || !strings.Contains(err.Error(), name+"): is required") {
			t.Errorf("restore without %s: %v", name, err)
		}
	}

	// backup verify: the audit keys only.
	verify := Default()
	verify.Audit.Keys = NewSecret(testAuditKey)
	if err := verify.Validate(PurposeBackupVerify); err != nil {
		t.Errorf("verify with audit keys only: %v", err)
	}
	verify.Audit.Keys = Secret{}
	if err := verify.Validate(PurposeBackupVerify); err == nil || !strings.Contains(err.Error(), "PENTMAX_AUDIT_KEYS_FILE): is required") {
		t.Errorf("verify without audit keys: %v", err)
	}

	// max_age: 0 or 1h to 31 days.
	for _, ok := range []time.Duration{0, time.Hour, 26 * time.Hour, 31 * 24 * time.Hour} {
		c := validConfig()
		c.Backup.MaxAge = ok
		if err := c.Validate(PurposeServe); err != nil {
			t.Errorf("max_age %s: %v", ok, err)
		}
	}
	for _, bad := range []time.Duration{30 * time.Minute, 32 * 24 * time.Hour, -time.Hour} {
		c := validConfig()
		c.Backup.MaxAge = bad
		if err := c.Validate(PurposeServe); err == nil || !strings.Contains(err.Error(), "backup.max_age") {
			t.Errorf("max_age %s: %v", bad, err)
		}
	}
	if c := mustLoad(t, Source{Environ: []string{"PENTMAX_BACKUP_MAX_AGE=0", "PENTMAX_BACKUP_RECIPIENTS=" + x.Recipient().String()}}); c.Backup.MaxAge != 0 || c.Backup.Recipients == "" {
		t.Errorf("backup from the environment = %+v", c.Backup)
	}
	if Default().Backup.MaxAge != 26*time.Hour {
		t.Errorf("default max_age = %s", Default().Backup.MaxAge)
	}
}
