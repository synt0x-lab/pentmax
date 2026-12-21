package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
)

const auditUsage = `Usage: pentmax audit verify [-config FILE] [-anchor SEQ:HASH]... [-anchor-file FILE]...

Checks the integrity of the audit log: every event is present,
in order, linked to its predecessor and signed with a key from
PENTMAX_AUDIT_KEYS_FILE, and the chain head matches the last event.

With anchors it also checks that the chain still holds each
recorded position with its hash. That detects what the chain alone cannot:
the newest events deleted and the head moved back by someone with database
root access. Anchors come from:
  - the "anchor" line this command prints,
  - the "audit checkpoint" lines the server logs daily,
  - the anchor file an admin downloads on the Settings page (-anchor-file).
Keep them off this host. An anchor file of another installation is refused.

Uses the application database account and may run while the server is
running; events appended during the run are checked by the next run.

Exit status: 0 the chain is intact (and holds every anchor); 3 the chain is
broken or misses an anchor (the first broken position is printed); 1 the
check could not run; 78 invalid configuration; 2 invalid arguments.
`

// readAnchorFile reads an anchor file of at most a few kilobytes.
func readAnchorFile(name string) (audit.Anchor, error) {
	f, err := os.Open(name) //nolint:gosec // G304: the operator names the file on the command line.
	if err != nil {
		return audit.Anchor{}, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 8192))
	if err != nil {
		return audit.Anchor{}, err
	}
	return audit.ParseAnchorFile(b)
}

// exitTampered is returned by `audit verify` when the chain is broken, so
// that monitoring can tell tampering from an unavailable database.
const exitTampered = 3

// runAudit implements `pentmax audit`.
func runAudit(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, auditUsage)
		return exitUsage
	}
	switch args[0] {
	case "verify":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, auditUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax audit: unknown subcommand %q\n\n%s", args[0], auditUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	var anchors []audit.Anchor
	var anchorFiles []string
	fs.Func("anchor", "a recorded chain position SEQ:HASH (repeatable)", func(s string) error {
		a, err := audit.ParseAnchor(s)
		if err != nil {
			return err
		}
		anchors = append(anchors, a)
		return nil
	})
	fs.Func("anchor-file", "an anchor file downloaded from the Settings page (repeatable)", func(s string) error {
		anchorFiles = append(anchorFiles, s)
		return nil
	})
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax audit verify: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	var fromFiles []audit.Anchor
	for _, name := range anchorFiles {
		a, err := readAnchorFile(name)
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "pentmax audit verify: %s: %v\n", name, err)
			return exitUsage
		}
		fromFiles = append(fromFiles, a)
	}

	cfg, err := loadConfig(*configFile, e.environ, config.PurposeAdmin)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	keys, err := audit.KeyringFromConfig(cfg.Audit.Keys)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}

	driverLog := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pool, err := db.Open(ctx, cfg.Database, db.RoleApp, driverLog)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax audit verify: %v\n", err)
		return exitError
	}
	defer func() { _ = pool.Close() }()
	if err := db.CheckSchema(ctx, pool); err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax audit verify: database schema: %v (run 'pentmax migrate up')\n", err)
		return exitError
	}

	if len(fromFiles) > 0 {
		inst, err := store.New(pool).GetInstance(ctx)
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "pentmax audit verify: reading instance identity: %v\n", err)
			return exitError
		}
		for i, a := range fromFiles {
			if a.InstanceID != inst.ID {
				_, _ = fmt.Fprintf(e.stderr, "pentmax audit verify: %s belongs to installation %s, not to this one (%s)\n",
					anchorFiles[i], a.InstanceID, inst.ID)
				return exitUsage
			}
		}
		anchors = append(anchors, fromFiles...)
	}

	res, err := audit.Verify(ctx, pool, keys, anchors)
	var ce *audit.ChainError
	switch {
	case errors.As(err, &ce):
		_, _ = fmt.Fprintf(e.stdout, "FAILED: %v\n", ce)
		_, _ = fmt.Fprintf(e.stdout, "events verified before the failure: %d\n", res.Events)
		return exitTampered
	case err != nil:
		_, _ = fmt.Fprintf(e.stderr, "pentmax audit verify: %v\n", err)
		return exitError
	}

	_, _ = fmt.Fprintf(e.stdout, "OK: %d events verified\n", res.Events)
	if len(anchors) > 0 {
		_, _ = fmt.Fprintf(e.stdout, "anchors matched: %d\n", res.Anchors)
	}
	if res.Events > 0 {
		_, _ = fmt.Fprintf(e.stdout, "head hash: %s\n", res.HeadHash)
		_, _ = fmt.Fprintf(e.stdout, "anchor: %s (record it off this host)\n", res.Head())
	}
	for _, kid := range slices.Sorted(maps.Keys(res.KeyIDs)) {
		_, _ = fmt.Fprintf(e.stdout, "key %s: %d events\n", kid, res.KeyIDs[kid])
	}
	_, _ = fmt.Fprintf(e.stdout, "current signing key: %s\n", keys.CurrentKeyID())
	return exitOK
}
