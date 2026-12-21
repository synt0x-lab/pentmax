// Package config loads, validates and exposes the static configuration of
// Pentmax.
//
// Sources, from lowest to highest precedence:
//
//  1. built-in defaults (Default),
//  2. an optional YAML file (unknown keys are rejected),
//  3. PENTMAX_* environment variables derived from the YAML path, e.g.
//     server.listen_address → PENTMAX_SERVER_LISTEN_ADDRESS.
//
// Secrets (fields of type Secret) are accepted only from files named by
// *_FILE environment variables (Docker/Kubernetes secrets convention), e.g.
// PENTMAX_DATABASE_APP_PASSWORD_FILE. They are rejected in the YAML file and
// as plain environment variables.
package config

import "time"

// Config is the complete static configuration.
type Config struct {
	Server     Server     `yaml:"server"`
	Log        Log        `yaml:"log"`
	Database   Database   `yaml:"database"`
	Session    Session    `yaml:"session"`
	Auth       Auth       `yaml:"auth"`
	MFA        MFA        `yaml:"mfa"`
	Vault      Vault      `yaml:"vault"`
	Portal     Portal     `yaml:"portal"`
	Tokens     Tokens     `yaml:"tokens"`
	Audit      Audit      `yaml:"audit"`
	Storage    Storage    `yaml:"storage"`
	Uploads    Uploads    `yaml:"uploads"`
	Imports    Imports    `yaml:"imports"`
	Search     Search     `yaml:"search"`
	Retention  Retention  `yaml:"retention"`
	Monitoring Monitoring `yaml:"monitoring"`
	Backup     Backup     `yaml:"backup"`
	Findings   Findings   `yaml:"findings"`
	Reports    Reports    `yaml:"reports"`
	Renderer   Renderer   `yaml:"renderer"`
	Jobs       Jobs       `yaml:"jobs"`
	Mail       Mail       `yaml:"mail"`
}

// Mail TLS modes.
const (
	// MailTLSStartTLS upgrades the connection with STARTTLS and refuses to
	// send when the server does not offer it (submission, port 587).
	MailTLSStartTLS = "starttls"
	// MailTLSImplicit speaks TLS from the first byte (port 465).
	MailTLSImplicit = "tls"
	// MailTLSNone sends in clear text. Only for a relay on the same host or
	// a private network; the configuration must say so explicitly.
	MailTLSNone = "none"
)

// Mail configures outbound e-mail: password reset links, portal
// invitations and notifications, which carry links only, never content.
type Mail struct {
	// SMTPHost is the submission server's host name. Empty: pentmax sends no
	// mail; password reset is not offered and invitation links are shown to
	// the inviting admin. With TLS, the server's certificate must be valid
	// for this name.
	SMTPHost string `yaml:"smtp_host"`
	// SMTPPort is the submission port: 587 for STARTTLS, 465 for TLS.
	SMTPPort int `yaml:"smtp_port"`
	// TLS is MailTLSStartTLS, MailTLSImplicit or MailTLSNone.
	TLS string `yaml:"tls"`
	// ConnectAddress is the host:port pentmax dials instead of
	// SMTPHost:SMTPPort: the SMTP forwarder of the Compose stack, which
	// passes the connection on to SMTPHost:SMTPPort unchanged. TLS is still
	// end to end and verified for SMTPHost. Empty: dial SMTPHost directly.
	ConnectAddress string `yaml:"connect_address"`
	// Username and Password authenticate pentmax to the server (AUTH PLAIN,
	// only over TLS). Both empty: no authentication.
	Username string `yaml:"username"`
	Password Secret `yaml:"password"`
	// From is the sender address, optionally with a name:
	// "Pentmax <pentmax@example.com>".
	From string `yaml:"from"`
	// CAFile is a PEM file with the CA certificate(s) that verify the
	// server. Empty means the system roots.
	CAFile string `yaml:"ca_file"`
	// Timeout bounds one delivery: connecting, TLS and the SMTP dialogue.
	Timeout time.Duration `yaml:"timeout"`
}

// Enabled reports whether outbound mail is configured.
func (m *Mail) Enabled() bool { return m.SMTPHost != "" }

// Renderer configures the connection to the renderer container.
type Renderer struct {
	// URL is the renderer's base URL, e.g. http://renderer:8090. Empty
	// means no renderer is configured: rendering is unavailable.
	URL string `yaml:"url"`
	// Token is the shared secret the renderer requires; the same value is
	// in the renderer's RENDERER_TOKEN_FILE.
	Token Secret `yaml:"token"`
	// Timeout bounds one request to the renderer, transfer included; it
	// must exceed the renderer's RENDERER_TIMEOUT.
	Timeout time.Duration `yaml:"timeout"`
	// MaxBundleBytes is the renderer's RENDERER_MAX_BUNDLE_BYTES; larger
	// bundles are refused before they are sent.
	MaxBundleBytes int64 `yaml:"max_bundle_bytes"`
	// MaxOutputBytes bounds an accepted document.
	MaxOutputBytes int64 `yaml:"max_output_bytes"`
}

// Jobs configures the background job queue.
type Jobs struct {
	// Workers is the number of jobs pentmax runs at the same time.
	Workers int `yaml:"workers"`
	// Retention is how long finished jobs are kept before they are deleted.
	Retention time.Duration `yaml:"retention"`
}

// Reports configures reports.
type Reports struct {
	// Locales is a comma-separated list of the report languages that
	// engagements and finding library translations may use, as canonical
	// BCP 47 tags (e.g. "en, de, pt-BR"). It must contain "en", the
	// fallback language.
	Locales string `yaml:"locales"`
	// TemplatesPath is the directory of the report template versions:
	// uploads only, one file per version, not encrypted.
	TemplatesPath string `yaml:"templates_path"`
	// TemplateMaxBytes caps an uploaded template ZIP and, separately, its
	// unpacked files.
	TemplateMaxBytes int64 `yaml:"template_max_bytes"`
}

// Findings configures findings.
type Findings struct {
	// CVSSDefault is the CVSS version ("3.1" or "4.0") the calculator starts
	// with for a new finding. Every finding can use either.
	CVSSDefault string `yaml:"cvss_default"`
}

// Storage backends.
const (
	// StorageVolume keeps encrypted files in a local directory (a Docker
	// volume in the Compose stack).
	StorageVolume = "volume"
	// StorageS3 keeps encrypted files in an S3-compatible bucket.
	StorageS3 = "s3"
)

// Storage configures the encrypted file storage. Files are
// encrypted by the application before they reach the backend; the backend
// only ever sees ciphertext under random names.
type Storage struct {
	// Backend is StorageVolume or StorageS3.
	Backend string `yaml:"backend"`
	// Keys are the key-encryption keys, one per line: 32 random bytes,
	// base64url-encoded. The last line wraps the data keys of new files;
	// earlier lines are kept to unwrap older ones until `pentmax storage
	// rewrap` has moved them to the current key.
	Keys Secret `yaml:"keys"`
	// Path is the directory of the volume backend.
	Path string `yaml:"path"`
	// S3 configures the S3 backend.
	S3 StorageS3Config `yaml:"s3"`
}

// StorageS3Config configures the S3-compatible backend.
type StorageS3Config struct {
	// Endpoint is the base URL of the service, e.g. https://s3.example.com.
	// Empty uses AWS S3 of Region.
	Endpoint string `yaml:"endpoint"`
	// Region is the signing region (any value the service accepts, e.g.
	// us-east-1 for most S3-compatible servers).
	Region string `yaml:"region"`
	// Bucket must exist; pentmax never creates or configures buckets.
	Bucket string `yaml:"bucket"`
	// Prefix is prepended to every object name, e.g. "pentmax/".
	Prefix string `yaml:"prefix"`
	// PathStyle addresses the bucket in the path instead of the host name
	// (needed by most self-hosted S3-compatible servers).
	PathStyle bool `yaml:"path_style"`
	// AllowHTTP permits an http:// endpoint. Objects are encrypted either
	// way, but object names, sizes and signed requests are then visible on
	// the network; use it only on a private network on the same host.
	AllowHTTP bool `yaml:"allow_http"`
	// CAFile is a PEM file with the CA certificate(s) that verify the
	// endpoint. Empty means the system roots.
	CAFile string `yaml:"ca_file"`
	// AccessKeyID identifies the credentials.
	AccessKeyID string `yaml:"access_key_id"`
	// SecretAccessKey is the secret of the credentials.
	SecretAccessKey Secret `yaml:"secret_access_key"`
}

// Uploads configures file uploads.
type Uploads struct {
	// MaxBytes caps the size of one uploaded file.
	MaxBytes int64 `yaml:"max_bytes"`
	// Timeout bounds the transfer of one upload or download; it replaces
	// server.read_timeout and server.write_timeout for these requests.
	Timeout time.Duration `yaml:"timeout"`
	// EngagementQuotaBytes caps the stored bytes of one engagement across
	// all its files: general files, authorization documents, evidence and
	// evidence previews.
	EngagementQuotaBytes int64 `yaml:"engagement_quota_bytes"`
}

// Audit forwarding modes.
const (
	// AuditForwardLog additionally writes every committed audit event to the
	// application log as JSON (message "audit event"), from where a log
	// shipper can copy it off the host.
	AuditForwardLog = "log"
	// AuditForwardNone keeps audit events in the database only.
	AuditForwardNone = "none"
)

// Audit configures the tamper-evident audit log.
type Audit struct {
	// Keys are the HMAC keys of the hash chain, one per line. The last line
	// signs new events; earlier lines are kept to verify older events after
	// a rotation. Each key is identified in the events by a fingerprint, so
	// keys have no names.
	Keys Secret `yaml:"keys"`
	// Forward is AuditForwardLog or AuditForwardNone.
	Forward string `yaml:"forward"`
}

// Server configures the HTTP server.
type Server struct {
	// ListenAddress is the TCP address to listen on, e.g. ":8080".
	ListenAddress string `yaml:"listen_address"`
	// ReadHeaderTimeout bounds reading the request headers (Slowloris).
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	// ReadTimeout bounds reading the entire request including the body.
	ReadTimeout time.Duration `yaml:"read_timeout"`
	// WriteTimeout bounds writing the response.
	WriteTimeout time.Duration `yaml:"write_timeout"`
	// IdleTimeout bounds keep-alive idle time.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// ShutdownTimeout bounds graceful shutdown.
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
	// MaxHeaderBytes caps the size of request headers.
	MaxHeaderBytes int `yaml:"max_header_bytes"`
	// MaxBodyBytes caps request bodies for regular API requests. File uploads
	// have their own limit, uploads.max_bytes.
	MaxBodyBytes int64 `yaml:"max_body_bytes"`
	// TrustedProxies is a comma-separated list of IP addresses or CIDR
	// ranges of reverse proxies whose X-Forwarded-For header is trusted to
	// determine the client address (throttling, audit). Empty (the default)
	// trusts no proxy: the TCP peer address is the client address.
	TrustedProxies string `yaml:"trusted_proxies"`
}

// Session configures browser sessions.
type Session struct {
	// IdleTimeout ends a session after this much inactivity.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// AbsoluteTimeout ends a session this long after sign-in, regardless of
	// activity.
	AbsoluteTimeout time.Duration `yaml:"absolute_timeout"`
}

// Auth configures sign-in throttling.
type Auth struct {
	// LoginMaxFailures is the number of consecutive failed sign-ins after
	// which an account is temporarily locked.
	LoginMaxFailures int `yaml:"login_max_failures"`
	// LoginLockout is the first lockout duration; it doubles with every
	// further failure up to LoginLockoutMax.
	LoginLockout time.Duration `yaml:"login_lockout"`
	// LoginLockoutMax caps the lockout duration.
	LoginLockoutMax time.Duration `yaml:"login_lockout_max"`
	// LoginRateLimit is the number of sign-in attempts one client address
	// may make per LoginRateWindow (all accounts together).
	LoginRateLimit int `yaml:"login_rate_limit"`
	// LoginRateWindow is the window of LoginRateLimit.
	LoginRateWindow time.Duration `yaml:"login_rate_window"`
	// PasswordResetTTL is how long a password reset link stays valid;
	// it needs mail.
	PasswordResetTTL time.Duration `yaml:"password_reset_ttl"`
	// TemporaryPasswordTTL is how long a password set by an administrator
	// (or `pentmax admin`) can be used to sign in before it must have been
	// changed; 0 keeps it usable until it is changed.
	TemporaryPasswordTTL time.Duration `yaml:"temporary_password_ttl"`
}

// MFA configures multi-factor authentication.
type MFA struct {
	// Keys encrypt the TOTP secrets and WebAuthn credential records, one key
	// per line: 32 random bytes as base64url. The last line encrypts new
	// values; earlier lines are kept to decrypt older ones until `pentmax mfa
	// rewrap` has moved them to the current key.
	Keys Secret `yaml:"keys"`
	// Issuer names pentmax in authenticator apps (the otpauth issuer).
	Issuer string `yaml:"issuer"`
	// WebAuthnRPID is the WebAuthn relying party ID: the host name users
	// open pentmax at, or a registrable parent domain of it, without scheme
	// or port (e.g. pentmax.example.com). Security keys and passkeys are
	// bound to it; changing it later makes every registered key unusable.
	WebAuthnRPID string `yaml:"webauthn_rp_id"`
	// WebAuthnOrigins is a comma-separated list of the origins users open
	// pentmax at (e.g. https://pentmax.example.com). Every host must be the
	// RP ID or a subdomain of it.
	WebAuthnOrigins string `yaml:"webauthn_origins"`
}

// Vault configures the credential vault.
type Vault struct {
	// Keys wrap the data keys of the vault entries, one key per line: 32
	// random bytes as base64url. The last line wraps the data keys of new
	// secrets; earlier lines are kept to open older ones until `pentmax vault
	// rewrap` has moved them to the current key. Kept apart from the storage
	// and MFA keys, so that a leak of one file does not open the others.
	Keys Secret `yaml:"keys"`
}

// Portal configures the client portal.
type Portal struct {
	// URL is the origin client users open the portal at (e.g.
	// https://portal.example.com), used to build invitation links. It must
	// be one of mfa.webauthn_origins, because portal users set up a second
	// factor there. Empty: the internal application builds links from its
	// own origin, which suits a single host name for both.
	URL string `yaml:"url"`
	// InvitationTTL is how long an invitation link stays valid.
	InvitationTTL time.Duration `yaml:"invitation_ttl"`
	// RateLimit is the number of changes and report downloads one portal
	// account may make per RateWindow.
	RateLimit int `yaml:"rate_limit"`
	// RateWindow is the window of RateLimit.
	RateWindow time.Duration `yaml:"rate_window"`
}

// Tokens configures personal API tokens.
type Tokens struct {
	// DefaultLifetime is the lifetime of a token whose request names none;
	// whole days.
	DefaultLifetime time.Duration `yaml:"default_lifetime"`
	// MaxLifetime is the longest lifetime a token may have; whole days, at
	// most 365. Every token expires.
	MaxLifetime time.Duration `yaml:"max_lifetime"`
	// MaxPerUser bounds the unexpired tokens of one user.
	MaxPerUser int `yaml:"max_per_user"`
}

// Imports configures tool imports.
type Imports struct {
	// MaxBytes caps an uploaded Burp, Nessus or Nmap file.
	MaxBytes int64 `yaml:"max_bytes"`
}

// Search configures the scoped search.
type Search struct {
	// RateLimit is the number of searches one user may run per RateWindow.
	RateLimit int `yaml:"rate_limit"`
	// RateWindow is the window of RateLimit.
	RateWindow time.Duration `yaml:"rate_window"`
}

// Log configures application logging.
type Log struct {
	// Level is one of debug, info, warn, error.
	Level string `yaml:"level"`
	// Format is "json" (default, for production) or "text" (development).
	Format string `yaml:"format"`
}

// Database TLS modes.
const (
	// DatabaseTLSDisabled uses unencrypted connections. Acceptable only when
	// the database is reachable exclusively over a private network on the
	// same host (e.g. the internal Compose network).
	DatabaseTLSDisabled = "disabled"
	// DatabaseTLSVerify requires TLS and verifies the server certificate and
	// host name against TLSCAFile, or the system roots when it is empty.
	DatabaseTLSVerify = "verify"
)

// Database configures the MySQL connection. Two distinct database users are
// used: AppUser (DML only) for the server and MigrateUser (DDL) for
// migrations.
type Database struct {
	Host            string `yaml:"host"`
	Port            int    `yaml:"port"`
	Name            string `yaml:"name"`
	AppUser         string `yaml:"app_user"`
	AppPassword     Secret `yaml:"app_password"`
	MigrateUser     string `yaml:"migrate_user"`
	MigratePassword Secret `yaml:"migrate_password"`
	// TLS is DatabaseTLSDisabled or DatabaseTLSVerify.
	TLS string `yaml:"tls"`
	// TLSCAFile is a PEM file with the CA certificate(s) used to verify the
	// server when TLS is DatabaseTLSVerify. Empty means the system roots.
	TLSCAFile string `yaml:"tls_ca_file"`
	// ConnectTimeout bounds establishing a single connection.
	ConnectTimeout time.Duration `yaml:"connect_timeout"`
	// MaxOpenConns caps the number of open connections in the pool.
	MaxOpenConns int `yaml:"max_open_conns"`
	// MaxIdleConns caps the number of idle connections kept in the pool.
	MaxIdleConns int `yaml:"max_idle_conns"`
	// ConnMaxLifetime recycles connections well before the server's
	// wait_timeout closes them.
	ConnMaxLifetime time.Duration `yaml:"conn_max_lifetime"`
}

// Retention configures data retention.
type Retention struct {
	// EvidenceDays is the number of days after engagement closure before
	// evidence is purged. 0 keeps evidence forever and must be set
	// explicitly; the default is 180.
	EvidenceDays int `yaml:"evidence_days"`
	// DryRun makes the retention loop log the engagements it would purge
	// instead of purging them.
	DryRun bool `yaml:"dry_run"`
}

// Monitoring configures the disk monitor.
type Monitoring struct {
	// MinFreePercent is the free space, in percent of a file system,
	// below which the server logs "disk space low" every hour. 0 turns the
	// warning off; the admin page still shows the space.
	MinFreePercent int `yaml:"min_free_percent"`
}

// Backup configures backups.
type Backup struct {
	// Recipients are the age public keys (age1…, or age1pq1… for the
	// post-quantum hybrid) that `pentmax backup create` encrypts archives
	// to, separated by commas or spaces. They are not secrets: the matching
	// identities, which decrypt, stay off the server.
	Recipients string `yaml:"recipients"`
	// MaxAge is the age of the newest finished backup after which the server
	// logs "backup overdue" every hour. 0 turns the warning off; the admin
	// page still shows the last backup.
	MaxAge time.Duration `yaml:"max_age"`
}

// Default returns the built-in defaults. Loading starts from these values,
// so a key that is absent from all sources keeps its default, while an
// explicitly configured zero value (e.g. evidence_days: 0) is preserved.
func Default() Config {
	return Config{
		Server: Server{
			ListenAddress:     ":8080",
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			ShutdownTimeout:   20 * time.Second,
			MaxHeaderBytes:    32 << 10, // 32 KiB
			MaxBodyBytes:      1 << 20,  // 1 MiB
		},
		Log: Log{
			Level:  "info",
			Format: "json",
		},
		Database: Database{
			Host:            "mysql",
			Port:            3306,
			Name:            "pentmax",
			AppUser:         "pentmax_app",
			MigrateUser:     "pentmax_migrate",
			TLS:             DatabaseTLSDisabled,
			ConnectTimeout:  10 * time.Second,
			MaxOpenConns:    20,
			MaxIdleConns:    10,
			ConnMaxLifetime: 30 * time.Minute,
		},
		Session: Session{
			IdleTimeout:     30 * time.Minute,
			AbsoluteTimeout: 12 * time.Hour,
		},
		Auth: Auth{
			LoginMaxFailures:     5,
			LoginLockout:         time.Minute,
			LoginLockoutMax:      time.Hour,
			LoginRateLimit:       20,
			LoginRateWindow:      10 * time.Minute,
			PasswordResetTTL:     30 * time.Minute,
			TemporaryPasswordTTL: 7 * 24 * time.Hour,
		},
		MFA: MFA{
			Issuer: "Pentmax",
		},
		Portal: Portal{
			InvitationTTL: 72 * time.Hour,
			RateLimit:     60,
			RateWindow:    10 * time.Minute,
		},
		Tokens: Tokens{
			DefaultLifetime: 30 * 24 * time.Hour,
			MaxLifetime:     90 * 24 * time.Hour,
			MaxPerUser:      20,
		},
		Audit: Audit{
			Forward: AuditForwardLog,
		},
		Storage: Storage{
			Backend: StorageVolume,
			Path:    "/var/lib/pentmax/files",
		},
		Uploads: Uploads{
			MaxBytes: 100 << 20, // 100 MiB
			Timeout:  15 * time.Minute,
			// 2 GiB
			EngagementQuotaBytes: 2 << 30,
		},
		Imports: Imports{
			MaxBytes: 64 << 20, // 64 MiB
		},
		Search: Search{
			RateLimit:  30,
			RateWindow: time.Minute,
		},
		Retention: Retention{
			EvidenceDays: 180,
		},
		Monitoring: Monitoring{
			MinFreePercent: 10,
		},
		Backup: Backup{
			// A daily backup plus two hours of slack for a slow run.
			MaxAge: 26 * time.Hour,
		},
		Findings: Findings{
			CVSSDefault: "3.1",
		},
		Reports: Reports{
			Locales:          FallbackLocale,
			TemplatesPath:    "/var/lib/pentmax/templates",
			TemplateMaxBytes: 64 << 20, // 64 MiB
		},
		Renderer: Renderer{
			Timeout:        3 * time.Minute,
			MaxBundleBytes: 256 << 20, // 256 MiB
			MaxOutputBytes: 256 << 20,
		},
		Jobs: Jobs{
			Workers:   1,
			Retention: 7 * 24 * time.Hour,
		},
		Mail: Mail{
			SMTPPort: 587,
			TLS:      MailTLSStartTLS,
			Timeout:  30 * time.Second,
		},
	}
}
