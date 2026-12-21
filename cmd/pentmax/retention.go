package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
)

const retentionUsage = `Usage: pentmax retention plan [-config FILE]

Lists the closed and cancelled engagements whose retention period
(retention.evidence_days) ends within 30 days, oldest first:
"due" ones are purged by the server's next hourly run (unless
retention.dry_run is set), the others on the date shown. Changes nothing.

Uses the application database account and may run while the server is
running. The output names engagements and clients; treat it as internal.

Exit status: 0 listed (also when nothing is due); 1 the list could not be
read; 78 invalid configuration.
`

// runRetention implements `pentmax retention`.
func runRetention(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, retentionUsage)
		return exitUsage
	}
	switch args[0] {
	case "plan":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, retentionUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax retention: unknown subcommand %q\n\n%s", args[0], retentionUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("retention plan", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax retention plan: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	cfg, err := loadConfig(*configFile, e.environ, config.PurposeAdmin)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	days := cfg.Retention.EvidenceDays
	if days == 0 {
		_, _ = fmt.Fprintln(e.stdout, "The automatic purge is off (retention.evidence_days: 0).")
		return exitOK
	}

	driverLog := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pool, err := db.Open(ctx, cfg.Database, db.RoleApp, driverLog)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax retention plan: %v\n", err)
		return exitError
	}
	defer func() { _ = pool.Close() }()
	if err := db.CheckSchema(ctx, pool); err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax retention plan: database schema: %v (run 'pentmax migrate up')\n", err)
		return exitError
	}

	svc := lifecycle.New(lifecycle.Options{DB: pool})
	plan, err := svc.Plan(ctx, days)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax retention plan: %v\n", err)
		return exitError
	}
	mode := ""
	if cfg.Retention.DryRun {
		mode = " (dry run: the server only logs them)"
	}
	_, _ = fmt.Fprintf(e.stdout, "Retention: %d days%s\n", days, mode)
	if len(plan) == 0 {
		_, _ = fmt.Fprintln(e.stdout, "Nothing is due within 30 days.")
		return exitOK
	}
	now := time.Now()
	for _, c := range plan {
		when := "due"
		if !c.Due(now) {
			when = "on " + c.DueAt.UTC().Format(time.DateOnly)
		}
		_, _ = fmt.Fprintf(e.stdout, "%s  %-9s  %-13s  %s (%s)\n", c.ID, c.State, when, c.Name, c.Client)
	}
	return exitOK
}
