package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/backup"
	"github.com/synt0x-lab/pentmax/internal/buildinfo"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/logging"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/vault"
)

const backupUsage = `Usage: pentmax backup <create|verify|restore|keygen> [flags]

Encrypted backups of the database, the stored files and the report
template versions in one archive.

Subcommands:
  create  -out FILE|DIR/ [-config FILE]
          Write an archive of a consistent database snapshot and the blobs
          it refers to, encrypted to backup.recipients and signed with the
          audit key. FILE is written as FILE.partial and renamed when
          complete; DIR/ (or an existing directory) names it
          pentmax-<UTC time>.age inside; "-" writes to standard output.
          Records the backup
          (Settings page) and audits it (backup.create). Uses the
          application account; the server may keep running.
  verify  -in FILE -identity FILE [-config FILE]
          Decrypt and check a whole archive without writing anything: its
          structure, every row and blob, the counts and the signature.
          Needs only the audit keys.
  restore -in FILE -identity FILE -yes [-config FILE]
          Restore an archive into an EMPTY schema and EMPTY stores: verify
          it, migrate to its schema version, load it, apply the remaining
          migrations, check the audit chain and record backup.restore. Uses
          the migration account and needs every key ring the data uses.
          Start the server only afterwards. Sessions are not restored:
          everyone signs in again.
  keygen  -out FILE [-pq]
          Create an age identity in FILE (mode 0600, never overwritten) and
          print its public key for backup.recipients. Keep FILE off the
          server: it decrypts every backup. -pq makes a post-quantum hybrid
          key (age1pq1…).

Keys: the archive holds no key ring. Back up the audit, storage, MFA and
vault key files separately; a restore refuses an archive whose data needs a
key that is not configured.

Exit status: 0 success; 1 failure; 2 invalid arguments; 3 the archive is
not authentic or damaged (verify, restore); 78 invalid configuration.
`

// exitBadArchive is returned when an archive does not verify, so that a
// drill can tell a damaged or forged archive from an unavailable database.
const exitBadArchive = 3

// runBackup implements `pentmax backup`.
func runBackup(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, backupUsage)
		return exitUsage
	}
	sub := args[0]
	switch sub {
	case "create", "verify", "restore", "keygen":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, backupUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup: unknown subcommand %q\n\n%s", sub, backupUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("backup "+sub, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	out := fs.String("out", "", "archive to write (create), identity file to create (keygen)")
	in := fs.String("in", "", "archive to read")
	identity := fs.String("identity", "", "age identity file that decrypts the archive")
	yes := fs.Bool("yes", false, "confirm 'restore'")
	pq := fs.Bool("pq", false, "post-quantum hybrid key (keygen)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup %s: unexpected arguments: %s\n", sub, strings.Join(fs.Args(), " "))
		return exitUsage
	}
	// Flags are checked before the configuration and the database, so a
	// forgotten flag never has side effects.
	usageErr := func(msg string) int {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup %s: %s\n", sub, msg)
		return exitUsage
	}
	switch sub {
	case "create":
		if *out == "" || *in != "" || *identity != "" || *yes || *pq {
			return usageErr("needs -out FILE (or -out -) and no other flags but -config")
		}
	case "verify", "restore":
		if *in == "" || *identity == "" || *out != "" || *pq {
			return usageErr("needs -in FILE and -identity FILE")
		}
		if sub == "restore" && !*yes {
			return usageErr("this writes the whole database and the stores; re-run with -yes to confirm")
		}
		if sub == "verify" && *yes {
			return usageErr("-yes is only valid for 'restore'")
		}
	case "keygen":
		if *out == "" || *in != "" || *identity != "" || *yes || *configFile != "" {
			return usageErr("needs -out FILE (and optionally -pq)")
		}
		return backupKeygen(e, *out, *pq)
	}

	purpose := map[string]config.Purpose{
		"create": config.PurposeBackup, "verify": config.PurposeBackupVerify, "restore": config.PurposeRestore,
	}[sub]
	cfg, err := loadConfig(*configFile, e.environ, purpose)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	switch sub {
	case "create":
		return backupCreate(ctx, e, cfg, *out)
	case "verify":
		return backupVerify(ctx, e, cfg, *in, *identity)
	default:
		return backupRestore(ctx, e, cfg, *in, *identity)
	}
}

func backupKeygen(e env, out string, pq bool) int {
	var secret, public string
	if pq {
		k, err := age.GenerateHybridIdentity()
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "pentmax backup keygen: %v\n", err)
			return exitError
		}
		secret, public = k.String(), k.Recipient().String()
	} else {
		k, err := age.GenerateX25519Identity()
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "pentmax backup keygen: %v\n", err)
			return exitError
		}
		secret, public = k.String(), k.Recipient().String()
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator names the file.
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup keygen: %v (an existing file is never overwritten)\n", err)
		return exitError
	}
	content := fmt.Sprintf("# created: %s\n# public key: %s\n%s\n", time.Now().UTC().Format(time.RFC3339), public, secret)
	if _, err := io.WriteString(f, content); err != nil {
		_ = f.Close()
		_ = os.Remove(out) //nolint:gosec // G703: the operator names the file.
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup keygen: %v\n", err)
		return exitError
	}
	if err := f.Close(); err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup keygen: %v\n", err)
		return exitError
	}
	_, _ = fmt.Fprintf(e.stdout, "%s\n", public)
	_, _ = fmt.Fprintf(e.stderr, "identity written to %s: keep it off the server; set the public key above as backup.recipients\n", out)
	return exitOK
}

// readIdentities reads an age identity file of at most a few kilobytes.
func readIdentities(name string) ([]age.Identity, error) {
	f, err := os.Open(name) //nolint:gosec // G304: the operator names the file on the command line.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	ids, err := age.ParseIdentities(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return ids, nil
}

func backupCreate(ctx context.Context, e env, cfg config.Config, out string) int {
	fail := func(err error) int {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup create: %v\n", err)
		return exitError
	}
	recipients, err := config.BackupRecipients(cfg.Backup.Recipients)
	if err != nil {
		return fail(err)
	}
	auditKeys, err := audit.KeyringFromConfig(cfg.Audit.Keys)
	if err != nil {
		return fail(err)
	}
	logOut, err := logging.New(e.stderr, logging.FormatJSON, slog.LevelInfo)
	if err != nil {
		return fail(err)
	}
	driverLog := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pool, err := db.Open(ctx, cfg.Database, db.RoleApp, driverLog)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = pool.Close() }()
	files, closeFiles, err := storage.Open(cfg.Storage)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = closeFiles() }()
	tmpls, err := storage.OpenVolume(cfg.Reports.TemplatesPath)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = tmpls.Close() }()

	// The archive goes to FILE.partial first, so that a half-written one is
	// never mistaken for a backup.
	var (
		w       = e.stdout
		f       *os.File
		partial string
	)
	if out != "-" {
		out = archivePath(out, time.Now())
		partial = out + ".partial"
		f, err = os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator names the file.
		if err != nil {
			return fail(err)
		}
		w = f
	}
	res, err := backup.Create(ctx, backup.Options{
		DB: pool, Files: files, Templates: tmpls, AuditKeys: auditKeys, Recipients: recipients,
		Version: buildinfo.Get().Version,
	}, w)
	if f != nil {
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = renameNew(partial, out)
		}
		if err != nil {
			_ = os.Remove(partial) //nolint:gosec // G703: the operator names the file.
		}
	}
	if err != nil {
		return fail(err)
	}

	rec := audit.New(audit.Options{DB: pool, Keys: auditKeys, Log: logOut, Forward: cfg.Audit.Forward == config.AuditForwardLog})
	runID, err := backup.Record(ctx, rec, audit.Actor{Source: audit.SourceCLI}, res)
	if err != nil {
		return fail(fmt.Errorf("the archive is complete, but recording it failed: %w", err))
	}
	report := e.stdout
	if out == "-" {
		report = e.stderr
	}
	_, _ = fmt.Fprintf(report, "backup %s\n", runID)
	if out != "-" {
		_, _ = fmt.Fprintf(report, "file: %s\n", out)
	}
	_, _ = fmt.Fprintf(report, "snapshot: %s (schema version %d)\n", res.SnapshotAt.Format(time.RFC3339), res.SchemaVersion)
	_, _ = fmt.Fprintf(report, "tables: %d, rows: %d\n", res.Tables, res.Rows)
	_, _ = fmt.Fprintf(report, "files: %d (%d bytes), report template versions: %d (%d bytes)\n", res.Files, res.FileBytes, res.Templates, res.TemplateBytes)
	_, _ = fmt.Fprintf(report, "archive: %d bytes, sha256 %s\n", res.ArchiveBytes, hex.EncodeToString(res.ArchiveSHA256[:]))
	if len(res.Missing) > 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup create: WARNING: %d stored files were missing (purged since the snapshot, or lost); see 'pentmax backup verify'\n", len(res.Missing))
	}
	return exitOK
}

// archivePath names the archive inside out when out is a directory (a
// trailing separator, or an existing directory).
func archivePath(out string, now time.Time) string {
	dir := strings.HasSuffix(out, "/") || strings.HasSuffix(out, string(os.PathSeparator))
	if st, err := os.Stat(out); err == nil && st.IsDir() { //nolint:gosec // G703: the operator names the directory.
		dir = true
	}
	if !dir {
		return out
	}
	return filepath.Join(out, "pentmax-"+now.UTC().Format("20060102T150405Z")+".age")
}

// renameNew renames from to to, refusing to replace an existing file.
func renameNew(from, to string) error {
	if _, err := os.Stat(to); err == nil { //nolint:gosec // G703: the operator names the file.
		return fmt.Errorf("%s already exists", to)
	}
	if err := os.Rename(from, to); err != nil { //nolint:gosec // G703: the operator names the file.
		return err
	}
	if d, err := os.Open(filepath.Dir(to)); err == nil { //nolint:gosec // G304: the archive's own directory.
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func backupVerify(ctx context.Context, e env, cfg config.Config, in, identity string) int {
	ids, err := readIdentities(identity)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup verify: %v\n", err)
		return exitUsage
	}
	auditKeys, err := audit.KeyringFromConfig(cfg.Audit.Keys)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	f, err := os.Open(in) //nolint:gosec // G304: the operator names the archive.
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup verify: %v\n", err)
		return exitError
	}
	defer func() { _ = f.Close() }()
	s, err := backup.Verify(ctx, f, ids, auditKeys)
	if err != nil {
		_, _ = fmt.Fprintf(e.stdout, "FAILED: %v\n", err)
		return exitBadArchive
	}
	printSummary(e.stdout, s)
	return exitOK
}

func printSummary(w io.Writer, s backup.Summary) {
	var rows int64
	for _, t := range s.End.Tables {
		rows += t.Rows
	}
	m := s.Manifest
	_, _ = fmt.Fprintf(w, "OK: archive verified (%d bytes, sha256 %s)\n", s.Bytes, s.Digest)
	_, _ = fmt.Fprintf(w, "snapshot: %s, schema version %d, pentmax %s\n", m.SnapshotAt.Format(time.RFC3339), m.SchemaVersion, m.PentmaxVersion)
	if m.InstanceID != "" {
		_, _ = fmt.Fprintf(w, "installation: %s\n", m.InstanceID)
	}
	_, _ = fmt.Fprintf(w, "tables: %d, rows: %d\n", len(m.Tables), rows)
	_, _ = fmt.Fprintf(w, "files: %d (%d bytes), report template versions: %d (%d bytes)\n",
		s.End.Files, s.End.FileBytes, s.End.Templates, s.End.TemplateBytes)
	for _, ring := range []string{backup.RingAudit, backup.RingStorage, backup.RingMFA, backup.RingVault} {
		if ids := m.KeyIDs[ring]; len(ids) > 0 {
			_, _ = fmt.Fprintf(w, "%s keys needed: %s\n", ring, strings.Join(ids, ", "))
		}
	}
	if len(s.End.Missing) > 0 {
		_, _ = fmt.Fprintf(w, "missing blobs (rows without content after a restore): %d\n", len(s.End.Missing))
		for _, name := range s.End.Missing {
			_, _ = fmt.Fprintf(w, "  %s\n", name)
		}
	}
}

func backupRestore(ctx context.Context, e env, cfg config.Config, in, identity string) int {
	ids, err := readIdentities(identity)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup restore: %v\n", err)
		return exitUsage
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(e.stderr, "pentmax backup restore: %v\n", err)
		return exitError
	}
	auditKeys, err := audit.KeyringFromConfig(cfg.Audit.Keys)
	if err != nil {
		return fail(err)
	}
	storageKeys, err := storage.KeyringFromConfig(cfg.Storage.Keys)
	if err != nil {
		return fail(err)
	}
	mfaKeys, err := mfa.KeyringFromConfig(cfg.MFA.Keys)
	if err != nil {
		return fail(err)
	}
	vaultKeys, err := vault.KeyringFromConfig(cfg.Vault.Keys)
	if err != nil {
		return fail(err)
	}
	logOut, err := logging.New(e.stderr, logging.FormatJSON, slog.LevelInfo)
	if err != nil {
		return fail(err)
	}
	driverLog := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pool, err := db.Open(ctx, cfg.Database, db.RoleMigrate, driverLog)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = pool.Close() }()
	files, closeFiles, err := storage.Open(cfg.Storage)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = closeFiles() }()
	tmpls, err := storage.OpenVolume(cfg.Reports.TemplatesPath)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = tmpls.Close() }()
	for _, st := range []storage.Backend{files, tmpls} {
		if err := st.Check(ctx); err != nil {
			return fail(err)
		}
	}

	res, err := backup.Restore(ctx, backup.RestoreOptions{
		DB: pool, DBName: cfg.Database.Name, Files: files, Templates: tmpls, Identities: ids,
		AuditKeys: auditKeys,
		Rings:     map[string]backup.KeyRing{backup.RingStorage: storageKeys, backup.RingMFA: mfaKeys, backup.RingVault: vaultKeys},
		Open:      func() (io.ReadCloser, error) { return os.Open(in) }, //nolint:gosec // G304: the operator names the archive.
		Log:       logOut,
		Progress:  func(s string) { _, _ = fmt.Fprintf(e.stderr, "pentmax backup restore: %s\n", s) },
	})
	if err != nil {
		if backup.IsArchiveError(err) {
			_, _ = fmt.Fprintf(e.stdout, "FAILED: %v\n", err)
			return exitBadArchive
		}
		return fail(err)
	}
	printSummary(e.stdout, res.Summary)
	_, _ = fmt.Fprintf(e.stdout, "restored: %d rows, schema version %d -> %d, %d audit events verified, in %s\n",
		res.Rows, res.FromVersion, res.ToVersion, res.AuditEvents, res.Duration.Round(time.Second))
	_, _ = fmt.Fprintln(e.stdout, "next: start the server; every user signs in again")
	return exitOK
}
