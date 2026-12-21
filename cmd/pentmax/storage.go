package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/logging"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

const storageUsage = `Usage: pentmax storage <status|rewrap> [-config FILE]

Key management of the encrypted file storage. Every file has its
own data key, wrapped by a key-encryption key from PENTMAX_STORAGE_KEYS_FILE
(the last line wraps new files; earlier lines only unwrap).

Subcommands:
  status   Show how many files each key-encryption key wraps and whether
           the key is configured. A key with files must stay in the file.
  rewrap   Re-wrap the data keys of all files with the current (last) key.
           File contents are not re-encrypted. Audited (storage.rewrap).

Rotation: append a new key as the last line, restart the server, run
'pentmax storage rewrap', check 'pentmax storage status', then remove the
old key and restart again.

Uses the application database account and the server's configuration; it
may run while the server is running. The storage backend is not accessed.

Exit status: 0 success; 1 failure (e.g. a file whose key is not configured);
78 invalid configuration.
`

// runStorage implements `pentmax storage`.
func runStorage(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, storageUsage)
		return exitUsage
	}
	sub := args[0]
	switch sub {
	case "status", "rewrap":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, storageUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax storage: unknown subcommand %q\n\n%s", sub, storageUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("storage "+sub, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax storage %s: unexpected arguments: %s\n", sub, strings.Join(fs.Args(), " "))
		return exitUsage
	}

	cfg, err := loadConfig(*configFile, e.environ, config.PurposeServe)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	svc, closeDB, err := openStorageAdmin(ctx, cfg, e)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax storage %s: %v\n", sub, err)
		return exitError
	}
	defer closeDB()

	if sub == "rewrap" {
		n, err := svc.Rewrap(ctx, audit.Actor{Source: audit.SourceCLI})
		_, _ = fmt.Fprintf(e.stdout, "rewrapped: %d files\n", n)
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "pentmax storage rewrap: %v\n", err)
			return exitError
		}
	}
	return storageStatus(ctx, e, svc)
}

// storageStatus prints the key usage table; it fails when files depend on a
// key that is not configured (they cannot be downloaded).
func storageStatus(ctx context.Context, e env, svc *attachments.Service) int {
	usage, err := svc.KeyUsage(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax storage: %v\n", err)
		return exitError
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KEY ID\tFILES\tCONFIGURED\tCURRENT")
	missing := false
	for _, u := range usage {
		missing = missing || (!u.Configured && u.Files > 0)
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", u.KeyID, u.Files, yesNo(u.Configured), yesNo(u.Current))
	}
	if err := tw.Flush(); err != nil {
		return exitError
	}
	if missing {
		_, _ = fmt.Fprintln(e.stderr, "pentmax storage: files depend on a key that is not configured; restore it to PENTMAX_STORAGE_KEYS_FILE")
		return exitError
	}
	return exitOK
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// openStorageAdmin connects with the application account and builds the
// attachment service without a storage backend: key management only touches
// the metadata.
func openStorageAdmin(ctx context.Context, cfg config.Config, e env) (*attachments.Service, func(), error) {
	keys, err := storage.KeyringFromConfig(cfg.Storage.Keys)
	if err != nil {
		return nil, nil, err
	}
	auditKeys, err := audit.KeyringFromConfig(cfg.Audit.Keys)
	if err != nil {
		return nil, nil, err
	}
	logOut, err := logging.New(e.stderr, logging.FormatJSON, slog.LevelInfo)
	if err != nil {
		return nil, nil, err
	}
	driverLog := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pool, err := db.Open(ctx, cfg.Database, db.RoleApp, driverLog)
	if err != nil {
		return nil, nil, err
	}
	closeDB := func() { _ = pool.Close() }
	if err := db.CheckSchema(ctx, pool); err != nil {
		closeDB()
		return nil, nil, fmt.Errorf("database schema: %w (run 'pentmax migrate up')", err)
	}
	rec := audit.New(audit.Options{DB: pool, Keys: auditKeys, Log: logOut, Forward: cfg.Audit.Forward == config.AuditForwardLog})
	svc := attachments.New(attachments.Options{
		DB: pool, Audit: rec, Keys: keys, MaxBytes: cfg.Uploads.MaxBytes, Log: logOut,
	})
	return svc, closeDB, nil
}
