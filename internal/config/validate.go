package config

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"filippo.io/age"
	"golang.org/x/text/language"
)

// Purpose selects which settings are required for a command.
type Purpose int

const (
	// PurposeServe validates the configuration for `pentmax serve`.
	PurposeServe Purpose = iota + 1
	// PurposeMigrate validates the configuration for `pentmax migrate`.
	PurposeMigrate
	// PurposeAdmin validates the configuration for the operator commands
	// `pentmax admin` and `pentmax audit`: the application database and
	// the audit keys, but no file storage (`pentmax storage` uses
	// PurposeServe).
	PurposeAdmin
	// PurposeRenderer validates the configuration for `pentmax renderer
	// check`: the renderer connection only.
	PurposeRenderer
	// PurposeBackup validates the configuration for `pentmax backup create`:
	// the application database, the audit keys (they sign the
	// archive), the file storage backend without its keys (blobs are copied
	// encrypted) and backup.recipients.
	PurposeBackup
	// PurposeRestore validates the configuration for `pentmax backup
	// restore`: the migration database account, the file storage and every
	// key ring the restored data needs (audit, storage, MFA, vault).
	PurposeRestore
	// PurposeBackupVerify validates the configuration for `pentmax backup
	// verify`: the audit keys only; no database, no storage.
	PurposeBackupVerify
	// PurposeSMTPForward validates the configuration for `pentmax
	// smtp-forward`: mail.smtp_host and mail.smtp_port only.
	PurposeSMTPForward
)

// needsApp reports whether a purpose uses the application database account
// and writes or verifies audit events.
func (p Purpose) needsApp() bool { return p == PurposeServe || p == PurposeAdmin || p == PurposeBackup }

// needsAuditKeys reports whether a purpose signs or checks audit events or
// backup archives.
func (p Purpose) needsAuditKeys() bool {
	return p.needsApp() || p == PurposeRestore || p == PurposeBackupVerify
}

// needsKeyRings reports whether a purpose opens stored files, second factors
// and vault entries, or must prove that their keys are present (a restore).
func (p Purpose) needsKeyRings() bool { return p == PurposeServe || p == PurposeRestore }

// usesStorage reports whether a purpose reads or writes the storage backend.
func (p Purpose) usesStorage() bool {
	return p == PurposeServe || p == PurposeBackup || p == PurposeRestore
}

const (
	// MinSecretLength is the minimum length of configured secrets.
	MinSecretLength = 16
	// minSecretDistinctChars rejects low-variety values such as
	// "aaaaaaaaaaaaaaaa".
	minSecretDistinctChars = 8
	// maxEvidenceDays is 100 years.
	maxEvidenceDays = 36500
	// maxDBConns caps the connection pool; MySQL's default max_connections
	// is 151.
	maxDBConns = 1000
)

var (
	dbHostPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	dbNamePattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	dbUserPattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
)

// placeholderFragments are substrings that indicate an example or
// placeholder value instead of a generated secret (case-insensitive).
var placeholderFragments = []string{
	"changeme", "change_me", "change-me", "change me",
	"replaceme", "replace_me", "replace-me", "replace me",
	"placeholder", "example", "sample", "dummy", "default",
	"password", "passwd", "secret", "pentmax",
	"todo", "fixme", "xxxx", "1234", "qwerty", "letmein",
}

// Validate checks the configuration for the given purpose and returns all
// problems at once (joined), or nil.
func (c *Config) Validate(p Purpose) error {
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}

	add(c.Server.validate())
	add(c.Log.validate())
	add(c.Database.validate(p))
	add(c.Session.validate())
	add(c.Auth.validate())
	add(c.MFA.validate(p))
	add(c.Vault.validate(p))
	add(c.Portal.validate(&c.MFA))
	add(c.Tokens.validate())
	add(c.Audit.validate(p))
	add(c.Storage.validate(p))
	add(c.Uploads.validate())
	add(c.Imports.validate())
	add(c.Search.validate())
	add(c.Retention.validate())
	add(intInRange("monitoring.min_free_percent", int64(c.Monitoring.MinFreePercent), 0, 50))
	add(c.Backup.validate(p))
	add(c.Findings.validate())
	add(c.Reports.validate())
	add(c.Renderer.validate(p))
	add(c.Jobs.validate())
	add(c.Mail.validate(p))

	return errors.Join(errs...)
}

// Limits of the renderer and job settings.
const (
	minRendererBytes = 1 << 20
	maxRendererBytes = 4 << 30
	// MaxJobWorkers bounds jobs.workers.
	MaxJobWorkers = 16
)

func (r *Renderer) validate(p Purpose) error {
	var errs []error
	switch {
	case r.URL == "" && p == PurposeRenderer:
		errs = append(errs, keyError("renderer.url", false, "is required"))
	case r.URL != "":
		u, err := url.Parse(r.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
			u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			errs = append(errs, keyError("renderer.url", false, "must be a base URL such as http://renderer:8090"))
		}
		errs = append(errs, validateSecret("renderer.token", r.Token, true))
	}
	errs = append(errs,
		durationBetween("renderer.timeout", r.Timeout, 10*time.Second, 40*time.Minute),
		intInRange("renderer.max_bundle_bytes", r.MaxBundleBytes, minRendererBytes, maxRendererBytes),
		intInRange("renderer.max_output_bytes", r.MaxOutputBytes, minRendererBytes, maxRendererBytes),
	)
	return errors.Join(errs...)
}

func (j *Jobs) validate() error {
	return errors.Join(
		intInRange("jobs.workers", int64(j.Workers), 1, MaxJobWorkers),
		durationBetween("jobs.retention", j.Retention, time.Hour, 365*24*time.Hour),
	)
}

// FallbackLocale is the report language every list of locales must contain:
// templates and library entries fall back to it.
const FallbackLocale = "en"

// MaxLocales bounds reports.locales and the translations of one finding
// library entry.
const MaxLocales = 20

// localePattern admits language[-Script][-REGION] in canonical case, nothing
// else: no extensions, variants or private use, which no report needs and
// which would make two spellings of one language possible.
var localePattern = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z][a-z]{3})?(-[A-Z]{2}|-[0-9]{3})?$`)

// ValidLocale reports whether s is a canonical BCP 47 tag of the accepted
// form, e.g. "en", "de", "pt-BR" or "zh-Hant-TW".
func ValidLocale(s string) bool {
	if !localePattern.MatchString(s) {
		return false
	}
	t, err := language.Parse(s)
	return err == nil && t.String() == s && s != "und"
}

// ParseLocales parses reports.locales: a comma-separated list of canonical
// tags without duplicates that contains FallbackLocale. The order is kept;
// it is the order the SPA offers them in.
func ParseLocales(s string) ([]string, error) {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !ValidLocale(item) {
			return nil, fmt.Errorf("%q is not a canonical BCP 47 language tag such as de or pt-BR", item)
		}
		if slices.Contains(out, item) {
			return nil, fmt.Errorf("%q is listed twice", item)
		}
		out = append(out, item)
	}
	if !slices.Contains(out, FallbackLocale) {
		return nil, fmt.Errorf("must contain %q, the fallback language", FallbackLocale)
	}
	if len(out) > MaxLocales {
		return nil, fmt.Errorf("at most %d locales are allowed", MaxLocales)
	}
	return out, nil
}

// maxTemplateBytes bounds reports.template_max_bytes: a template is read
// into memory, unpacked and stored whole.
const maxTemplateBytes = 1 << 30

func (r *Reports) validate() error {
	var errs []error
	if _, err := ParseLocales(r.Locales); err != nil {
		errs = append(errs, keyError("reports.locales", false, "%v", err))
	}
	if strings.TrimSpace(r.TemplatesPath) == "" || strings.IndexFunc(r.TemplatesPath, unicode.IsControl) >= 0 {
		errs = append(errs, keyError("reports.templates_path", false, "must be a directory path without control characters"))
	}
	if r.TemplateMaxBytes < 1<<20 || r.TemplateMaxBytes > maxTemplateBytes {
		errs = append(errs, keyError("reports.template_max_bytes", false, "must be between 1 MiB and 1 GiB"))
	}
	return errors.Join(errs...)
}

func (f *Findings) validate() error {
	switch f.CVSSDefault {
	case "3.1", "4.0":
		return nil
	default:
		return keyError("findings.cvss_default", false, `must be "3.1" or "4.0"`)
	}
}

// keyError formats an error for a configuration key, naming both the YAML
// path and the environment variable. It must never include secret values.
func keyError(path string, secret bool, format string, args ...any) error {
	return fmt.Errorf("%s (%s): %s", path, EnvName(path, secret), fmt.Sprintf(format, args...))
}

func (s *Server) validate() error {
	var errs []error

	if host, port, err := net.SplitHostPort(s.ListenAddress); err != nil {
		errs = append(errs, keyError("server.listen_address", false, "must be host:port, e.g. :8080"))
	} else if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 || strings.ContainsAny(host, " \t") {
		errs = append(errs, keyError("server.listen_address", false, "invalid host or port"))
	}

	errs = append(errs,
		durationInRange("server.read_header_timeout", s.ReadHeaderTimeout, time.Minute),
		durationInRange("server.read_timeout", s.ReadTimeout, 10*time.Minute),
		durationInRange("server.write_timeout", s.WriteTimeout, 10*time.Minute),
		durationInRange("server.idle_timeout", s.IdleTimeout, 30*time.Minute),
		durationInRange("server.shutdown_timeout", s.ShutdownTimeout, 5*time.Minute),
		intInRange("server.max_header_bytes", int64(s.MaxHeaderBytes), 4<<10, 1<<20),
		intInRange("server.max_body_bytes", s.MaxBodyBytes, 1<<10, 64<<20),
	)
	if s.ReadTimeout < s.ReadHeaderTimeout {
		errs = append(errs, keyError("server.read_timeout", false, "must not be shorter than server.read_header_timeout"))
	}
	if _, err := ParseTrustedProxies(s.TrustedProxies); err != nil {
		errs = append(errs, keyError("server.trusted_proxies", false, "%v", err))
	}

	return errors.Join(errs...)
}

// maxTrustedProxies bounds the trusted proxy list.
const maxTrustedProxies = 32

// ParseTrustedProxies parses a comma-separated list of IP addresses and CIDR
// ranges (server.trusted_proxies). Ranges that cover every address
// (0.0.0.0/0, ::/0) are rejected: trusting every peer would let any client
// choose its own address through X-Forwarded-For.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(item, "/") {
			var err error
			if p, err = netip.ParsePrefix(item); err != nil {
				return nil, fmt.Errorf("%q is not an IP address or CIDR range", item)
			}
		} else {
			a, err := netip.ParseAddr(item)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%q is not an IP address or CIDR range", item)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q: use the plain IPv4 form", item)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%q would trust every address", item)
		}
		out = append(out, p)
	}
	if len(out) > maxTrustedProxies {
		return nil, fmt.Errorf("at most %d entries are allowed", maxTrustedProxies)
	}
	return out, nil
}

func (s *Session) validate() error {
	var errs []error
	errs = append(errs,
		durationBetween("session.idle_timeout", s.IdleTimeout, time.Minute, 24*time.Hour),
		durationBetween("session.absolute_timeout", s.AbsoluteTimeout, 5*time.Minute, 30*24*time.Hour),
	)
	if s.AbsoluteTimeout < s.IdleTimeout {
		errs = append(errs, keyError("session.absolute_timeout", false, "must not be shorter than session.idle_timeout"))
	}
	return errors.Join(errs...)
}

func (a *Auth) validate() error {
	var errs []error
	errs = append(errs,
		intInRange("auth.login_max_failures", int64(a.LoginMaxFailures), 3, 100),
		durationBetween("auth.login_lockout", a.LoginLockout, time.Second, time.Hour),
		durationBetween("auth.login_lockout_max", a.LoginLockoutMax, time.Second, 24*time.Hour),
		intInRange("auth.login_rate_limit", int64(a.LoginRateLimit), 1, 10000),
		durationBetween("auth.login_rate_window", a.LoginRateWindow, time.Second, 24*time.Hour),
		durationBetween("auth.password_reset_ttl", a.PasswordResetTTL, 5*time.Minute, 24*time.Hour),
	)
	if a.TemporaryPasswordTTL != 0 {
		errs = append(errs, durationBetween("auth.temporary_password_ttl", a.TemporaryPasswordTTL, time.Hour, 90*24*time.Hour))
	}
	if a.LoginLockoutMax < a.LoginLockout {
		errs = append(errs, keyError("auth.login_lockout_max", false, "must not be shorter than auth.login_lockout"))
	}
	return errors.Join(errs...)
}

func (l *Log) validate() error {
	var errs []error
	switch l.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, keyError("log.level", false, "must be one of debug, info, warn, error"))
	}
	switch l.Format {
	case "json", "text":
	default:
		errs = append(errs, keyError("log.format", false, "must be json or text"))
	}
	return errors.Join(errs...)
}

func (d *Database) validate(p Purpose) error {
	var errs []error

	if !dbHostPattern.MatchString(d.Host) {
		errs = append(errs, keyError("database.host", false, "must be a host name or IP address"))
	}
	errs = append(errs, intInRange("database.port", int64(d.Port), 1, 65535))
	if !dbNamePattern.MatchString(d.Name) {
		errs = append(errs, keyError("database.name", false, "must match %s", dbNamePattern))
	}
	if !dbUserPattern.MatchString(d.AppUser) {
		errs = append(errs, keyError("database.app_user", false, "must match %s", dbUserPattern))
	}
	if !dbUserPattern.MatchString(d.MigrateUser) {
		errs = append(errs, keyError("database.migrate_user", false, "must match %s", dbUserPattern))
	}
	if strings.EqualFold(d.AppUser, d.MigrateUser) {
		errs = append(errs, keyError("database.migrate_user", false,
			"must differ from database.app_user (the application user must not have DDL rights)"))
	}

	errs = append(errs,
		validateSecret("database.app_password", d.AppPassword, p.needsApp()),
		validateSecret("database.migrate_password", d.MigratePassword, p == PurposeMigrate || p == PurposeRestore),
	)
	if d.AppPassword.IsSet() && d.MigratePassword.IsSet() &&
		subtle.ConstantTimeCompare([]byte(d.AppPassword.Reveal()), []byte(d.MigratePassword.Reveal())) == 1 {
		errs = append(errs, keyError("database.migrate_password", true, "must differ from database.app_password"))
	}

	switch d.TLS {
	case DatabaseTLSDisabled:
		if d.TLSCAFile != "" {
			errs = append(errs, keyError("database.tls_ca_file", false, "requires database.tls: %s", DatabaseTLSVerify))
		}
	case DatabaseTLSVerify:
	default:
		errs = append(errs, keyError("database.tls", false, "must be %s or %s", DatabaseTLSDisabled, DatabaseTLSVerify))
	}
	if strings.IndexFunc(d.TLSCAFile, unicode.IsControl) >= 0 {
		errs = append(errs, keyError("database.tls_ca_file", false, "must not contain control characters"))
	}

	errs = append(errs,
		durationInRange("database.connect_timeout", d.ConnectTimeout, time.Minute),
		intInRange("database.max_open_conns", int64(d.MaxOpenConns), 1, maxDBConns),
		intInRange("database.max_idle_conns", int64(d.MaxIdleConns), 0, maxDBConns),
		durationInRange("database.conn_max_lifetime", d.ConnMaxLifetime, 24*time.Hour),
	)
	if d.MaxIdleConns > d.MaxOpenConns {
		errs = append(errs, keyError("database.max_idle_conns", false, "must not exceed database.max_open_conns"))
	}

	return errors.Join(errs...)
}

const (
	// MinAuditKeyLength is the minimum length of an audit HMAC key. Generated
	// keys (task prod:secrets) are 43 base64url characters, i.e. 256 bits.
	MinAuditKeyLength = 32
	// maxAuditKeys bounds the key ring.
	maxAuditKeys = 16
)

// AuditKeys splits the audit key file into its keys, oldest first; the last
// one signs new events. It rejects empty lines, duplicates and weak keys.
// Error messages never contain key material.
func AuditKeys(s Secret) ([]Secret, error) {
	const path = "audit.keys"
	if !s.IsSet() {
		return nil, keyError(path, true, "is required")
	}
	lines := strings.Split(strings.ReplaceAll(s.Reveal(), "\r\n", "\n"), "\n")
	if len(lines) > maxAuditKeys {
		return nil, keyError(path, true, "at most %d keys are allowed; remove keys no longer needed for verification", maxAuditKeys)
	}
	keys := make([]Secret, 0, len(lines))
	seen := make(map[string]bool, len(lines))
	for i, line := range lines {
		n := i + 1
		switch {
		case line == "":
			return nil, keyError(path, true, "line %d is empty; the file holds one key per line", n)
		case len(line) < MinAuditKeyLength:
			return nil, keyError(path, true, "key on line %d must be at least %d characters long", n, MinAuditKeyLength)
		case seen[line]:
			return nil, keyError(path, true, "key on line %d is a duplicate", n)
		}
		if err := validateSecret(path, NewSecret(line), true); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		seen[line] = true
		keys = append(keys, NewSecret(line))
	}
	return keys, nil
}

func (a *Audit) validate(p Purpose) error {
	var errs []error
	switch a.Forward {
	case AuditForwardLog, AuditForwardNone:
	default:
		errs = append(errs, keyError("audit.forward", false, "must be %s or %s", AuditForwardLog, AuditForwardNone))
	}
	// Migrations do not write audit events; every other command does, and
	// the backup commands sign or check archives with these keys.
	if p.needsAuditKeys() || a.Keys.IsSet() {
		if _, err := AuditKeys(a.Keys); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

const (
	// StorageKeyBytes is the length of a storage key-encryption key
	// (AES-256).
	StorageKeyBytes = 32
	// maxStorageKeys bounds the key ring.
	maxStorageKeys = 16
	// MinUploadBytes is the smallest allowed uploads.max_bytes.
	MinUploadBytes = 1 << 20
	// MaxUploadBytes is the largest allowed uploads.max_bytes: the request
	// body limit of the bundled Caddy configuration.
	MaxUploadBytes = 1 << 30
	// MaxEngagementQuotaBytes is the largest allowed
	// uploads.engagement_quota_bytes (1 TiB). There is no "unlimited": an
	// engagement must not be able to fill the storage of every other one.
	MaxEngagementQuotaBytes = 1 << 40
)

var (
	s3BucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3RegionPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	// Segments start with a letter, digit, '_' or '-': no "." or "..".
	s3PrefixPattern = regexp.MustCompile(`^([A-Za-z0-9_-][A-Za-z0-9._-]{0,62}/){0,8}$`)
	s3KeyIDPattern  = regexp.MustCompile(`^[A-Za-z0-9+/=._-]{3,128}$`)
)

// StorageKeys decodes the storage key file into its keys, oldest first; the
// last one wraps the data keys of new files. Each line is 32 bytes encoded
// as base64url (with or without padding), as `task prod:secrets` writes
// them. It rejects empty lines, duplicates and keys of the wrong length.
// Error messages never contain key material.
func StorageKeys(s Secret) ([][]byte, error) {
	return aesKeyRing("storage.keys", s, "pentmax storage rewrap")
}

// MFAKeys decodes the MFA key file (mfa.keys) like StorageKeys: 32-byte
// base64url keys, oldest first; the last one encrypts new values.
func MFAKeys(s Secret) ([][]byte, error) {
	return aesKeyRing("mfa.keys", s, "pentmax mfa rewrap")
}

// aesKeyRing decodes a key file of AES-256 keys, one base64url key per line.
// rewrap names the command that moves values to the newest key.
func aesKeyRing(path string, s Secret, rewrap string) ([][]byte, error) {
	if !s.IsSet() {
		return nil, keyError(path, true, "is required")
	}
	lines := strings.Split(strings.ReplaceAll(s.Reveal(), "\r\n", "\n"), "\n")
	if len(lines) > maxStorageKeys {
		return nil, keyError(path, true, "at most %d keys are allowed; run `%s` and remove keys no longer used", maxStorageKeys, rewrap)
	}
	keys := make([][]byte, 0, len(lines))
	seen := make(map[string]bool, len(lines))
	for i, line := range lines {
		n := i + 1
		if line == "" {
			return nil, keyError(path, true, "line %d is empty; the file holds one key per line", n)
		}
		key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(line, "="))
		if err != nil || len(key) != StorageKeyBytes {
			return nil, keyError(path, true, "line %d must be %d random bytes encoded as base64url (43 characters)", n, StorageKeyBytes)
		}
		if distinctBytes(key) < minSecretDistinctChars {
			return nil, keyError(path, true, "key on line %d has too little variety; generate a random key", n)
		}
		if seen[string(key)] {
			return nil, keyError(path, true, "key on line %d is a duplicate", n)
		}
		seen[string(key)] = true
		keys = append(keys, key)
	}
	return keys, nil
}

// Limits of the MFA settings.
const (
	maxIssuerLength    = 64
	maxWebAuthnOrigins = 10
)

// rpIDPattern admits a lower-case DNS host name: labels of letters, digits
// and inner hyphens. An IP address is not a valid WebAuthn RP ID.
var rpIDPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidRPID reports whether s can be a WebAuthn relying party ID: a
// lower-case host name without scheme, port or trailing dot.
func ValidRPID(s string) bool {
	return len(s) <= 253 && rpIDPattern.MatchString(s)
}

// ParseWebAuthnOrigins parses mfa.webauthn_origins for rpID: a
// comma-separated list of origins (scheme://host[:port]) whose host is rpID
// or a subdomain of it. Only https is accepted, except http://localhost,
// which browsers treat as a secure context (development). Default ports are
// removed, so https://h:443 and https://h are the same origin.
func ParseWebAuthnOrigins(rpID, s string) ([]string, error) {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		u, err := url.Parse(item)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			(u.Path != "" && u.Path != "/") || u.Opaque != "" {
			return nil, fmt.Errorf("%q is not an origin such as https://pentmax.example.com", item)
		}
		host, port := strings.ToLower(u.Hostname()), u.Port()
		switch {
		case u.Scheme == "https":
		case u.Scheme == "http" && host == "localhost":
		default:
			return nil, fmt.Errorf("%q must use https (http only for localhost)", item)
		}
		if host != rpID && !strings.HasSuffix(host, "."+rpID) {
			return nil, fmt.Errorf("%q is not on the relying party ID %q or one of its subdomains", item, rpID)
		}
		if port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("%q has an invalid port", item)
			}
			if (u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
				port = ""
			}
		}
		origin := u.Scheme + "://" + host
		if port != "" {
			origin += ":" + port
		}
		if slices.Contains(out, origin) {
			return nil, fmt.Errorf("%q is listed twice", item)
		}
		out = append(out, origin)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one origin is required")
	}
	if len(out) > maxWebAuthnOrigins {
		return nil, fmt.Errorf("at most %d origins are allowed", maxWebAuthnOrigins)
	}
	return out, nil
}

// VaultKeys decodes the vault key file (vault.keys) like StorageKeys:
// 32-byte keys, one per line, the last one current.
func VaultKeys(s Secret) ([][]byte, error) {
	return aesKeyRing("vault.keys", s, "pentmax vault rewrap")
}

// The vault keys are required by `serve`, which seals and opens secrets,
// and by a restore, which proves that the restored entries can be opened.
func (v *Vault) validate(p Purpose) error {
	if p.needsKeyRings() || v.Keys.IsSet() {
		if _, err := VaultKeys(v.Keys); err != nil {
			return err
		}
	}
	return nil
}

func (m *MFA) validate(p Purpose) error {
	var errs []error
	if p.needsKeyRings() || m.Keys.IsSet() {
		if _, err := MFAKeys(m.Keys); err != nil {
			errs = append(errs, err)
		}
	}
	if !validLength(m.Issuer, 1, maxIssuerLength) || strings.ContainsRune(m.Issuer, ':') ||
		strings.IndexFunc(m.Issuer, unicode.IsControl) >= 0 || strings.TrimSpace(m.Issuer) != m.Issuer {
		errs = append(errs, keyError("mfa.issuer", false, "must be 1–%d characters without colons, control characters or surrounding spaces", maxIssuerLength))
	}
	if p == PurposeServe || m.WebAuthnRPID != "" || m.WebAuthnOrigins != "" {
		if !ValidRPID(m.WebAuthnRPID) {
			errs = append(errs, keyError("mfa.webauthn_rp_id", false,
				"must be the host name users open pentmax at, without scheme or port (e.g. pentmax.example.com; not an IP address)"))
		} else if _, err := ParseWebAuthnOrigins(m.WebAuthnRPID, m.WebAuthnOrigins); err != nil {
			errs = append(errs, keyError("mfa.webauthn_origins", false, "%v", err))
		}
	}
	return errors.Join(errs...)
}

// Bounds of portal.invitation_ttl: long enough to reach someone over a
// weekend, short enough that a forwarded link does not stay usable.
const (
	minInvitationTTL = 15 * time.Minute
	maxInvitationTTL = 14 * 24 * time.Hour
)

// Limits of the token settings.
const (
	day = 24 * time.Hour
	// MaxTokenLifetime bounds tokens.max_lifetime: every token expires
	// within a year.
	MaxTokenLifetime = 365 * day
	// MaxTokensPerUser bounds tokens.max_per_user.
	MaxTokensPerUser = 100
)

// validate checks the token settings: whole days, the default within the
// maximum.
func (t *Tokens) validate() error {
	errs := []error{
		durationBetween("tokens.default_lifetime", t.DefaultLifetime, day, MaxTokenLifetime),
		durationBetween("tokens.max_lifetime", t.MaxLifetime, day, MaxTokenLifetime),
		intInRange("tokens.max_per_user", int64(t.MaxPerUser), 1, MaxTokensPerUser),
	}
	if t.DefaultLifetime%day != 0 {
		errs = append(errs, keyError("tokens.default_lifetime", false, "must be a whole number of days, e.g. 720h"))
	}
	if t.MaxLifetime%day != 0 {
		errs = append(errs, keyError("tokens.max_lifetime", false, "must be a whole number of days, e.g. 2160h"))
	}
	if t.DefaultLifetime > t.MaxLifetime {
		errs = append(errs, keyError("tokens.default_lifetime", false, "must not be longer than tokens.max_lifetime"))
	}
	return errors.Join(errs...)
}

// validate checks the portal settings. portal.url must be one of the
// WebAuthn origins: invited users set up their second factor there, and a
// security key works only on a configured origin.
func (p *Portal) validate(m *MFA) error {
	errs := []error{
		durationBetween("portal.invitation_ttl", p.InvitationTTL, minInvitationTTL, maxInvitationTTL),
		intInRange("portal.rate_limit", int64(p.RateLimit), 1, 10000),
		durationBetween("portal.rate_window", p.RateWindow, time.Second, 24*time.Hour),
	}
	if p.URL != "" {
		if _, err := PortalOrigin(p.URL, m); err != nil {
			errs = append(errs, keyError("portal.url", false, "%v", err))
		}
	}
	return errors.Join(errs...)
}

// PortalOrigin normalizes portal.url to an origin and checks that it is one
// of mfa.webauthn_origins.
func PortalOrigin(s string, m *MFA) (string, error) {
	if !ValidRPID(m.WebAuthnRPID) {
		return "", errors.New("needs mfa.webauthn_rp_id and mfa.webauthn_origins")
	}
	if strings.Contains(s, ",") {
		return "", errors.New("must be one origin")
	}
	got, err := ParseWebAuthnOrigins(m.WebAuthnRPID, s)
	if err != nil {
		return "", err
	}
	allowed, err := ParseWebAuthnOrigins(m.WebAuthnRPID, m.WebAuthnOrigins)
	if err != nil {
		return "", errors.New("needs valid mfa.webauthn_origins")
	}
	if !slices.Contains(allowed, got[0]) {
		return "", fmt.Errorf("%q is not one of mfa.webauthn_origins", got[0])
	}
	return got[0], nil
}

// validLength checks a string length in characters.
func validLength(s string, minLen, maxLen int) bool {
	n := len([]rune(s))
	return n >= minLen && n <= maxLen
}

func distinctBytes(b []byte) int {
	var seen [256]bool
	n := 0
	for _, c := range b {
		if !seen[c] {
			seen[c] = true
			n++
		}
	}
	return n
}

func (s *Storage) validate(p Purpose) error {
	var errs []error
	// Only the server and `pentmax storage` (PurposeServe) handle files, and
	// a restore must prove their keys are present; other commands get the
	// keys checked when they are set. A backup copies blobs encrypted and
	// needs no key.
	if p.needsKeyRings() || s.Keys.IsSet() {
		if _, err := StorageKeys(s.Keys); err != nil {
			errs = append(errs, err)
		}
	}
	switch s.Backend {
	case StorageVolume:
		if strings.TrimSpace(s.Path) == "" || strings.IndexFunc(s.Path, unicode.IsControl) >= 0 {
			errs = append(errs, keyError("storage.path", false, "must be a directory path without control characters"))
		}
	case StorageS3:
		errs = append(errs, s.S3.validate(p))
	default:
		errs = append(errs, keyError("storage.backend", false, "must be %s or %s", StorageVolume, StorageS3))
	}
	return errors.Join(errs...)
}

func (s *StorageS3Config) validate(p Purpose) error {
	var errs []error
	if s.Endpoint != "" {
		u, err := url.Parse(s.Endpoint)
		switch {
		case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			(u.Path != "" && u.Path != "/"):
			errs = append(errs, keyError("storage.s3.endpoint", false, "must be a base URL such as https://s3.example.com:9000"))
		case u.Scheme == "http" && !s.AllowHTTP:
			errs = append(errs, keyError("storage.s3.endpoint", false, "uses http; set storage.s3.allow_http only for a private network on the same host"))
		case u.Scheme != "https" && u.Scheme != "http":
			errs = append(errs, keyError("storage.s3.endpoint", false, "must use https"))
		}
	}
	if s.AllowHTTP && s.CAFile != "" {
		errs = append(errs, keyError("storage.s3.ca_file", false, "has no effect with storage.s3.allow_http"))
	}
	if strings.IndexFunc(s.CAFile, unicode.IsControl) >= 0 {
		errs = append(errs, keyError("storage.s3.ca_file", false, "must not contain control characters"))
	}
	if !s3RegionPattern.MatchString(s.Region) {
		errs = append(errs, keyError("storage.s3.region", false, "is required, e.g. us-east-1"))
	}
	if !s3BucketPattern.MatchString(s.Bucket) || strings.Contains(s.Bucket, "..") {
		errs = append(errs, keyError("storage.s3.bucket", false, "must be an S3 bucket name (3–63 lower-case letters, digits, dots, hyphens)"))
	}
	if !s3PrefixPattern.MatchString(s.Prefix) {
		errs = append(errs, keyError("storage.s3.prefix", false, "must be empty or path segments ending in '/', e.g. pentmax/"))
	}
	if !s3KeyIDPattern.MatchString(s.AccessKeyID) {
		errs = append(errs, keyError("storage.s3.access_key_id", false, "is required"))
	}
	errs = append(errs, validateSecret("storage.s3.secret_access_key", s.SecretAccessKey, p.usesStorage()))
	return errors.Join(errs...)
}

func (u *Uploads) validate() error {
	return errors.Join(
		intInRange("uploads.max_bytes", u.MaxBytes, MinUploadBytes, MaxUploadBytes),
		durationBetween("uploads.timeout", u.Timeout, time.Minute, 2*time.Hour),
		// At least one file of the largest size must fit.
		intInRange("uploads.engagement_quota_bytes", u.EngagementQuotaBytes, max(u.MaxBytes, MinUploadBytes), MaxEngagementQuotaBytes),
	)
}

// Bounds of imports.max_bytes. Files are read as a stream, so the size
// does not count toward the memory budget; the upper bound keeps
// one import from occupying the import slot for long.
const (
	MinImportBytes = 1 << 20
	MaxImportBytes = 512 << 20
)

func (i *Imports) validate() error {
	return intInRange("imports.max_bytes", i.MaxBytes, MinImportBytes, MaxImportBytes)
}

func (s *Search) validate() error {
	return errors.Join(
		intInRange("search.rate_limit", int64(s.RateLimit), 1, 10000),
		durationBetween("search.rate_window", s.RateWindow, time.Second, 24*time.Hour),
	)
}

func (r *Retention) validate() error {
	return intInRange("retention.evidence_days", int64(r.EvidenceDays), 0, maxEvidenceDays)
}

// Limits of the backup settings.
const (
	// MaxBackupRecipients bounds backup.recipients.
	MaxBackupRecipients = 16
	minBackupMaxAge     = time.Hour
	maxBackupMaxAge     = 31 * day
)

// BackupRecipients parses backup.recipients: post-quantum age
// public keys ("age1pq1…") separated by commas or white space. X25519 keys
// ("age1…") are refused: archives copied today could be decrypted by a
// future quantum computer. Duplicates are refused. Passphrase (scrypt) recipients do not
// exist in this syntax, so nothing on the server can decrypt an archive.
func BackupRecipients(s string) ([]age.Recipient, error) {
	const path = "backup.recipients"
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	switch {
	case len(fields) == 0:
		return nil, keyError(path, false, "is required: the age public keys backups are encrypted to (see 'pentmax backup keygen')")
	case len(fields) > MaxBackupRecipients:
		return nil, keyError(path, false, "at most %d recipients are allowed", MaxBackupRecipients)
	}
	seen := make(map[string]bool, len(fields))
	out := make([]age.Recipient, 0, len(fields))
	for i, f := range fields {
		if seen[f] {
			return nil, keyError(path, false, "recipient %d is a duplicate", i+1)
		}
		seen[f] = true
		rs, err := age.ParsePostQuantumRecipients(strings.NewReader(f))
		if err != nil || len(rs) != 1 {
			return nil, keyError(path, false, "recipient %d is not a post-quantum age public key (age1pq1…); X25519 keys (age1…) are not accepted, create a key with 'pentmax backup keygen'", i+1)
		}
		out = append(out, rs[0])
	}
	return out, nil
}

func (b *Backup) validate(p Purpose) error {
	var errs []error
	if p == PurposeBackup || strings.TrimSpace(b.Recipients) != "" {
		if _, err := BackupRecipients(b.Recipients); err != nil {
			errs = append(errs, err)
		}
	}
	if b.MaxAge != 0 {
		errs = append(errs, durationBetween("backup.max_age", b.MaxAge, minBackupMaxAge, maxBackupMaxAge))
	}
	return errors.Join(errs...)
}

// validateSecret rejects missing (when required), short, low-variety,
// placeholder-like and control-character secrets. Messages never contain
// the value.
func validateSecret(path string, s Secret, required bool) error {
	if !s.IsSet() {
		if required {
			return keyError(path, true, "is required")
		}
		return nil
	}

	v := s.Reveal()
	switch {
	case len(v) < MinSecretLength:
		return keyError(path, true, "must be at least %d characters long", MinSecretLength)
	case strings.IndexFunc(v, unicode.IsControl) >= 0:
		return keyError(path, true, "must not contain control characters or line breaks")
	case isPlaceholder(v):
		return keyError(path, true, "looks like a placeholder or guessable value; generate a random secret")
	case distinctChars(v) < minSecretDistinctChars:
		return keyError(path, true, "has too little variety; generate a random secret")
	}
	return nil
}

// isPlaceholder reports whether v looks like an example/template value.
func isPlaceholder(v string) bool {
	lower := strings.ToLower(v)
	for _, f := range placeholderFragments {
		if strings.Contains(lower, f) {
			return true
		}
	}
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	return strings.Contains(v, "${") || strings.Contains(v, "{{")
}

func distinctChars(v string) int {
	seen := make(map[rune]struct{})
	for _, r := range v {
		seen[r] = struct{}{}
	}
	return len(seen)
}

// durationInRange requires at least one second; anything shorter is almost
// certainly a bare integer interpreted as nanoseconds.
func durationInRange(path string, d, maximum time.Duration) error {
	return durationBetween(path, d, time.Second, maximum)
}

func durationBetween(path string, d, minimum, maximum time.Duration) error {
	if d < minimum || d > maximum {
		return keyError(path, false, "must be between %s and %s (got %s)", minimum, maximum, d)
	}
	return nil
}

func intInRange(path string, n, minimum, maximum int64) error {
	if n < minimum || n > maximum {
		return keyError(path, false, "must be between %d and %d (got %d)", minimum, maximum, n)
	}
	return nil
}
