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

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/logging"
	"github.com/synt0x-lab/pentmax/internal/vault"
)

const vaultUsage = `Usage: pentmax vault <status|rewrap> [-config FILE]

Key management of the credential vault. Every secret is encrypted
with a data key of its own; the data keys are wrapped with a key from
PENTMAX_VAULT_KEYS_FILE (the last line wraps new data keys; earlier lines
only unwrap).

Subcommands:
  status   Show how many data keys each vault key wraps and whether the key
           is configured. A key that wraps data keys must stay in the file.
  rewrap   Wrap every data key with the current (last) key. The secrets are
           not decrypted. Audited (vault.rewrap).

Rotation: append a new key as the last line, restart the server, run
'pentmax vault rewrap', check 'pentmax vault status', then remove the old
key and restart again.

Uses the application database account and the server's configuration; it
may run while the server is running.

Exit status: 0 success; 1 failure (e.g. a data key whose vault key is not
configured); 78 invalid configuration.
`

// runVault implements `pentmax vault`.
func runVault(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, vaultUsage)
		return exitUsage
	}
	sub := args[0]
	switch sub {
	case "status", "rewrap":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, vaultUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax vault: unknown subcommand %q\n\n%s", sub, vaultUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("vault "+sub, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax vault %s: unexpected arguments: %s\n", sub, strings.Join(fs.Args(), " "))
		return exitUsage
	}

	cfg, err := loadConfig(*configFile, e.environ, config.PurposeServe)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	svc, rec, closeDB, err := openVaultAdmin(ctx, cfg, e)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax vault %s: %v\n", sub, err)
		return exitError
	}
	defer closeDB()

	if sub == "rewrap" {
		res, err := svc.Rewrap(ctx)
		_, _ = fmt.Fprintf(e.stdout, "rewrapped: %d data keys; failed: %d\n", res.Rewrapped, res.Failed)
		outcome := audit.OutcomeSuccess
		if err != nil || res.Failed > 0 {
			outcome = audit.OutcomeFailure
		}
		rec.Record(ctx, audit.Event{
			Action: audit.ActionVaultRewrap, Outcome: outcome, Source: audit.SourceCLI,
			Details: map[string]string{"rewrapped": fmt.Sprint(res.Rewrapped), "failed": fmt.Sprint(res.Failed)},
		})
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "pentmax vault rewrap: %v\n", err)
			return exitError
		}
	}
	return vaultStatus(ctx, e, svc)
}

// vaultStatus prints the key usage table; it fails when data keys depend on
// a vault key that is not configured (those secrets cannot be revealed).
func vaultStatus(ctx context.Context, e env, svc *vault.Service) int {
	usage, err := svc.KeyStatus(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax vault: %v\n", err)
		return exitError
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KEY ID\tSECRETS\tCONFIGURED\tCURRENT")
	missing := false
	for _, u := range usage {
		missing = missing || (!u.Configured && u.Sealed > 0)
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", u.KeyID, u.Sealed, yesNo(u.Configured), yesNo(u.Current))
	}
	if err := tw.Flush(); err != nil {
		return exitError
	}
	if missing {
		_, _ = fmt.Fprintln(e.stderr, "pentmax vault: secrets depend on a key that is not configured; restore it to PENTMAX_VAULT_KEYS_FILE")
		return exitError
	}
	return exitOK
}

// openVaultAdmin connects with the application account and builds the
// vault service and the audit log.
func openVaultAdmin(ctx context.Context, cfg config.Config, e env) (*vault.Service, *audit.Log, func(), error) {
	keys, err := vault.KeyringFromConfig(cfg.Vault.Keys)
	if err != nil {
		return nil, nil, nil, err
	}
	auditKeys, err := audit.KeyringFromConfig(cfg.Audit.Keys)
	if err != nil {
		return nil, nil, nil, err
	}
	logOut, err := logging.New(e.stderr, logging.FormatJSON, slog.LevelInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	driverLog := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pool, err := db.Open(ctx, cfg.Database, db.RoleApp, driverLog)
	if err != nil {
		return nil, nil, nil, err
	}
	closeDB := func() { _ = pool.Close() }
	if err := db.CheckSchema(ctx, pool); err != nil {
		closeDB()
		return nil, nil, nil, fmt.Errorf("database schema: %w (run 'pentmax migrate up')", err)
	}
	rec := audit.New(audit.Options{DB: pool, Keys: auditKeys, Log: logOut, Forward: cfg.Audit.Forward == config.AuditForwardLog})
	return vault.New(vault.Options{DB: pool, Audit: rec, Keys: keys}), rec, closeDB, nil
}
