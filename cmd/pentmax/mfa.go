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
	"github.com/synt0x-lab/pentmax/internal/mfa"
)

const mfaUsage = `Usage: pentmax mfa <status|rewrap> [-config FILE]

Key management of the second factors. TOTP secrets and WebAuthn
credential records are encrypted with a key from PENTMAX_MFA_KEYS_FILE (the
last line encrypts new values; earlier lines only decrypt).

Subcommands:
  status   Show how many values each key encrypts and whether the key is
           configured. A key that encrypts values must stay in the file.
  rewrap   Re-encrypt every value with the current (last) key. Pending TOTP
           set-ups are discarded instead (users start them again). Audited
           (mfa.rewrap).

Rotation: append a new key as the last line, restart the server, run
'pentmax mfa rewrap', check 'pentmax mfa status', then remove the old key
and restart again.

Uses the application database account and the server's configuration; it
may run while the server is running.

Exit status: 0 success; 1 failure (e.g. a value whose key is not
configured); 78 invalid configuration.
`

// runMFA implements `pentmax mfa`.
func runMFA(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, mfaUsage)
		return exitUsage
	}
	sub := args[0]
	switch sub {
	case "status", "rewrap":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, mfaUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax mfa: unknown subcommand %q\n\n%s", sub, mfaUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("mfa "+sub, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax mfa %s: unexpected arguments: %s\n", sub, strings.Join(fs.Args(), " "))
		return exitUsage
	}

	cfg, err := loadConfig(*configFile, e.environ, config.PurposeServe)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	svc, rec, closeDB, err := openMFAAdmin(ctx, cfg, e)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax mfa %s: %v\n", sub, err)
		return exitError
	}
	defer closeDB()

	if sub == "rewrap" {
		res, err := svc.Rewrap(ctx)
		_, _ = fmt.Fprintf(e.stdout, "rewrapped: %d TOTP secrets, %d security keys; discarded: %d pending TOTP set-ups; failed: %d\n",
			res.TOTP, res.WebAuthn, res.Discarded, res.Failed)
		outcome := audit.OutcomeSuccess
		if err != nil || res.Failed > 0 {
			outcome = audit.OutcomeFailure
		}
		rec.Record(ctx, audit.Event{
			Action: audit.ActionMFARewrap, Outcome: outcome, Source: audit.SourceCLI,
			Details: map[string]string{
				"totp": fmt.Sprint(res.TOTP), "webauthn": fmt.Sprint(res.WebAuthn),
				"discarded": fmt.Sprint(res.Discarded), "failed": fmt.Sprint(res.Failed),
			},
		})
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "pentmax mfa rewrap: %v\n", err)
			return exitError
		}
	}
	return mfaStatus(ctx, e, svc)
}

// mfaStatus prints the key usage table; it fails when values depend on a
// key that is not configured (those factors cannot be verified).
func mfaStatus(ctx context.Context, e env, svc *mfa.Service) int {
	usage, err := svc.KeyStatus(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax mfa: %v\n", err)
		return exitError
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KEY ID\tVALUES\tCONFIGURED\tCURRENT")
	missing := false
	for _, u := range usage {
		missing = missing || (!u.Configured && u.Sealed > 0)
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", u.KeyID, u.Sealed, yesNo(u.Configured), yesNo(u.Current))
	}
	if err := tw.Flush(); err != nil {
		return exitError
	}
	if missing {
		_, _ = fmt.Fprintln(e.stderr, "pentmax mfa: second factors depend on a key that is not configured; restore it to PENTMAX_MFA_KEYS_FILE")
		return exitError
	}
	return exitOK
}

// openMFAAdmin connects with the application account and builds the MFA
// service and the audit log.
func openMFAAdmin(ctx context.Context, cfg config.Config, e env) (*mfa.Service, *audit.Log, func(), error) {
	keys, err := mfa.KeyringFromConfig(cfg.MFA.Keys)
	if err != nil {
		return nil, nil, nil, err
	}
	origins, err := config.ParseWebAuthnOrigins(cfg.MFA.WebAuthnRPID, cfg.MFA.WebAuthnOrigins)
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
	svc, err := mfa.NewService(mfa.Options{
		DB: pool, Keys: keys, Issuer: cfg.MFA.Issuer, RPID: cfg.MFA.WebAuthnRPID, Origins: origins,
	})
	if err != nil {
		closeDB()
		return nil, nil, nil, err
	}
	return svc, rec, closeDB, nil
}
