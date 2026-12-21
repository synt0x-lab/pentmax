package db

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
)

const (
	testAppSecret     = "Qm9vdHN0cmFwVGVzdEFwcEtleQ1x7"  //nolint:gosec // G101: test fixture. gitleaks:allow
	testMigrateSecret = "dGVzdE1pZ3JhdGlvbktleTk4NzZ3Zg" //nolint:gosec // G101: test fixture. gitleaks:allow
)

func testConfig() config.Database {
	cfg := config.Default().Database
	cfg.AppPassword = config.NewSecret(testAppSecret)
	cfg.MigratePassword = config.NewSecret(testMigrateSecret)
	return cfg
}

func TestDriverConfigPerRole(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	tests := []struct {
		role         Role
		wantUser     string
		wantPassword string
	}{
		{RoleApp, "pentmax_app", testAppSecret},
		{RoleMigrate, "pentmax_migrate", testMigrateSecret},
	}
	for _, tt := range tests {
		t.Run(tt.role.String(), func(t *testing.T) {
			t.Parallel()
			mc, err := driverConfig(cfg, tt.role, nil)
			if err != nil {
				t.Fatal(err)
			}
			if mc.User != tt.wantUser || mc.Passwd != tt.wantPassword {
				t.Errorf("user = %q, password matches = %v; want %q", mc.User, mc.Passwd == tt.wantPassword, tt.wantUser)
			}
		})
	}
}

func TestDriverConfigSecurityDefaults(t *testing.T) {
	t.Parallel()

	mc, err := driverConfig(testConfig(), RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]bool{
		"tcp to host:port":        mc.Net == "tcp" && mc.Addr == "mysql:3306",
		"database name":           mc.DBName == "pentmax",
		"no multi statements":     !mc.MultiStatements,
		"no client interpolation": !mc.InterpolateParams,
		"no LOCAL INFILE":         !mc.AllowAllFiles,
		"no cleartext passwords":  !mc.AllowCleartextPasswords,
		"no old passwords":        !mc.AllowOldPasswords,
		"no plaintext fallback":   !mc.AllowFallbackToPlaintext,
		"reject read-only":        mc.RejectReadOnly,
		"parse time in UTC":       mc.ParseTime && mc.Loc == time.UTC,
		"collation":               mc.Collation == Collation,
		"strict sql_mode":         mc.Params["sql_mode"] == "'"+SQLMode+"'",
		"utc time_zone":           mc.Params["time_zone"] == "'+00:00'",
		"read committed":          mc.Params["transaction_isolation"] == "'READ-COMMITTED'",
		"no TLS when disabled":    mc.TLS == nil,
		"connect timeout":         mc.Timeout == 10*time.Second,
	}
	for name, ok := range checks {
		if !ok {
			t.Errorf("driver config: %s not satisfied", name)
		}
	}
}

func TestDriverConfigFormatsIPv6Address(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.Host = "::1"
	mc, err := driverConfig(cfg, RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if mc.Addr != "[::1]:3306" {
		t.Errorf("Addr = %q, want [::1]:3306", mc.Addr)
	}
}

func TestDriverConfigRejects(t *testing.T) {
	t.Parallel()

	noPassword := testConfig()
	noPassword.AppPassword = config.Secret{}
	if _, err := driverConfig(noPassword, RoleApp, nil); err == nil {
		t.Error("driverConfig accepted a missing password")
	}
	if _, err := driverConfig(testConfig(), Role(99), nil); err == nil {
		t.Error("driverConfig accepted an unknown role")
	}
}

func TestErrorsDoNotLeakPassword(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.TLS = config.DatabaseTLSVerify
	cfg.TLSCAFile = filepath.Join(t.TempDir(), "missing.pem")
	_, err := driverConfig(cfg, RoleApp, nil)
	if err == nil {
		t.Fatal("want error for missing CA file")
	}
	if strings.Contains(err.Error(), testAppSecret) {
		t.Errorf("error leaks the password: %v", err)
	}
}

func validSession() session {
	return session{
		version:         "8.4.13",
		sqlMode:         SQLMode,
		charsetClient:   Charset,
		charsetConn:     Charset,
		charsetResults:  Charset,
		collationConn:   Collation,
		timeZone:        TimeZone,
		isolation:       Isolation,
		schemaCharset:   sql.NullString{String: Charset, Valid: true},
		schemaCollation: sql.NullString{String: Collation, Valid: true},
	}
}

func TestSessionCheck(t *testing.T) {
	t.Parallel()

	if err := validSession().check(); err != nil {
		t.Fatalf("valid session rejected: %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(s *session)
		wantErr string
	}{
		{"missing strict mode", func(s *session) {
			s.sqlMode = strings.Replace(SQLMode, "STRICT_ALL_TABLES,", "", 1)
		}, "lacks STRICT_ALL_TABLES"},
		{"trans-only strict mode", func(s *session) {
			s.sqlMode = strings.Replace(SQLMode, "STRICT_ALL_TABLES", "STRICT_TRANS_TABLES", 1)
		}, "lacks STRICT_ALL_TABLES"},
		{"latin1 connection", func(s *session) { s.charsetConn = "latin1" }, "character_set_connection"},
		{"utf8mb3 results", func(s *session) { s.charsetResults = "utf8mb3" }, "character_set_results"},
		{"binary collation", func(s *session) { s.collationConn = "utf8mb4_bin" }, "collation_connection"},
		{"local time zone", func(s *session) { s.timeZone = "SYSTEM" }, "time_zone"},
		{"repeatable read", func(s *session) { s.isolation = "REPEATABLE-READ" }, "transaction_isolation"},
		{"latin1 schema", func(s *session) {
			s.schemaCharset = sql.NullString{String: "latin1", Valid: true}
		}, "schema default is latin1"},
		{"invisible schema", func(s *session) { s.schemaCharset = sql.NullString{} }, "not visible"},
		{"old server", func(s *session) { s.version = "8.0.40" }, "too old"},
		{"mariadb", func(s *session) { s.version = "11.4.2-MariaDB-ubu2404" }, "MariaDB"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := validSession()
			tt.mutate(&s)
			err := s.check()
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("check() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestSessionCheckReportsAllProblems(t *testing.T) {
	t.Parallel()

	s := validSession()
	s.timeZone = "SYSTEM"
	s.charsetClient = "latin1"
	err := s.check()
	for _, want := range []string{"time_zone", "character_set_client"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("check() = %v, want it to mention %s", err, want)
		}
	}
}

func TestCheckServerVersion(t *testing.T) {
	t.Parallel()

	for _, v := range []string{"8.4.0", "8.4.13", "8.4.13.1", "8.4.13-log", "9.1.0"} {
		if err := checkServerVersion(v); err != nil {
			t.Errorf("checkServerVersion(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range []string{"8.3.0", "5.7.44", "", "garbage", "8", "10.11.8-MariaDB"} {
		if err := checkServerVersion(v); err == nil {
			t.Errorf("checkServerVersion(%q) accepted", v)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		embedded []int64
		applied  []int64
		want     error
	}{
		{"current", []int64{1, 2}, []int64{1, 2}, nil},
		{"nothing applied", []int64{1, 2}, nil, ErrSchemaNotInitialized},
		{"pending", []int64{1, 2, 3}, []int64{1, 2}, ErrSchemaOutdated},
		{"missing in the middle", []int64{1, 2, 3}, []int64{1, 3}, ErrSchemaOutdated},
		{"newer database", []int64{1, 2}, []int64{1, 2, 3}, ErrSchemaNewer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := compareVersions(tt.embedded, tt.applied)
			if !errors.Is(err, tt.want) {
				t.Errorf("compareVersions() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestLatestVersion(t *testing.T) {
	t.Parallel()

	v, err := LatestVersion()
	if err != nil || v < 1 {
		t.Errorf("LatestVersion() = %d, %v", v, err)
	}
}

func TestRoleString(t *testing.T) {
	t.Parallel()

	if RoleApp.String() != "app" || RoleMigrate.String() != "migrate" || Role(7).String() != "role(7)" {
		t.Error("unexpected Role.String() output")
	}
}

// writeCA writes a self-signed CA certificate in PEM format.
func writeCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pentmax test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTLSConfig(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.TLS = config.DatabaseTLSVerify
	cfg.Host = "db.internal.example"

	t.Run("system roots", func(t *testing.T) {
		t.Parallel()
		tc, err := tlsConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if tc == nil || tc.RootCAs != nil || tc.InsecureSkipVerify || tc.ServerName != cfg.Host || tc.MinVersion != tls.VersionTLS12 {
			t.Errorf("unexpected TLS config: %+v", tc)
		}
	})

	t.Run("custom CA", func(t *testing.T) {
		t.Parallel()
		c := cfg
		c.TLSCAFile = writeCA(t)
		tc, err := tlsConfig(c)
		if err != nil {
			t.Fatal(err)
		}
		if tc.RootCAs == nil || tc.InsecureSkipVerify {
			t.Errorf("custom CA not applied: %+v", tc)
		}
	})

	t.Run("file without certificates", func(t *testing.T) {
		t.Parallel()
		c := cfg
		c.TLSCAFile = filepath.Join(t.TempDir(), "empty.pem")
		if err := os.WriteFile(c.TLSCAFile, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := tlsConfig(c); err == nil || !strings.Contains(err.Error(), "no PEM certificates") {
			t.Errorf("tlsConfig() = %v, want 'no PEM certificates'", err)
		}
	})

	t.Run("oversized file", func(t *testing.T) {
		t.Parallel()
		c := cfg
		c.TLSCAFile = filepath.Join(t.TempDir(), "big.pem")
		if err := os.WriteFile(c.TLSCAFile, make([]byte, maxCAFileBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := tlsConfig(c); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Errorf("tlsConfig() = %v, want 'too large'", err)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		tc, err := tlsConfig(testConfig())
		if err != nil || tc != nil {
			t.Errorf("tlsConfig(disabled) = %v, %v; want nil, nil", tc, err)
		}
	})

	t.Run("unknown mode", func(t *testing.T) {
		t.Parallel()
		c := cfg
		c.TLS = "skip-verify"
		if _, err := tlsConfig(c); err == nil {
			t.Error("tlsConfig accepted an unknown mode")
		}
	})
}

func TestBaseName(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"00001_instance.sql": "00001_instance.sql", "a/b/00002_x.sql": "00002_x.sql"} {
		if got := baseName(in); got != want {
			t.Errorf("baseName(%q) = %q, want %q", in, got, want)
		}
	}
}
