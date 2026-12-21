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
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
)

const migrateUsage = `Usage: pentmax migrate <subcommand> [flags]

Applies the database migrations embedded in this binary using the migration
database user (database.migrate_user). Concurrent runs are serialized.

Subcommands:
  up        Apply all pending migrations
  down      Roll back the most recent migration (drops its tables and data;
            requires -yes)
  status    List all migrations and whether they are applied
  version   Print the current schema version

Flags:
  -config FILE   path to the YAML configuration file (default: $PENTMAX_CONFIG)
  -yes           confirm 'down'
`

// runMigrate implements `pentmax migrate`.
func runMigrate(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, migrateUsage)
		return exitUsage
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "up", "down", "status", "version":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, migrateUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax migrate: unknown subcommand %q\n\n%s", sub, migrateUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("migrate "+sub, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	yes := fs.Bool("yes", false, "confirm 'down'")
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax migrate: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	// Checked before touching the configuration or the database, so a
	// forgotten flag never has side effects.
	if sub == "down" && !*yes {
		_, _ = fmt.Fprintln(e.stderr, "pentmax migrate down: this drops the tables of the most recent migration "+
			"and all data in them; re-run with -yes to confirm")
		return exitUsage
	}
	if sub != "down" && *yes {
		_, _ = fmt.Fprintf(e.stderr, "pentmax migrate %s: -yes is only valid for 'down'\n", sub)
		return exitUsage
	}

	cfg, err := loadConfig(*configFile, e.environ, config.PurposeMigrate)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}

	// The driver's internal messages go to stderr as text; command output
	// goes to stdout.
	driverLog := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pool, err := db.Open(ctx, cfg.Database, db.RoleMigrate, driverLog)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax migrate: %v\n", err)
		return exitError
	}
	defer func() { _ = pool.Close() }()

	m, err := db.NewMigrator(pool, cfg.Database.Name)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax migrate: %v\n", err)
		return exitError
	}

	if err := runMigrateSub(ctx, m, sub, e.stdout); err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax migrate %s: %v\n", sub, err)
		return exitError
	}
	return exitOK
}

func runMigrateSub(ctx context.Context, m *db.Migrator, sub string, out io.Writer) error {
	switch sub {
	case "up":
		res, err := m.Up(ctx)
		for _, r := range res {
			printResult(out, r)
		}
		if err != nil {
			return err
		}
		if len(res) == 0 {
			_, _ = fmt.Fprintln(out, "no pending migrations")
		}
		v, err := m.Version(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "schema version: %d\n", v)
		return err

	case "down":
		r, err := m.Down(ctx)
		if err != nil {
			return err
		}
		printResult(out, r)
		return nil

	case "status":
		st, err := m.Status(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "VERSION\tSTATE\tAPPLIED AT (UTC)\tNAME")
		for _, s := range st {
			state, at := "pending", "-"
			if s.Applied {
				state, at = "applied", s.AppliedAt.UTC().Format(time.DateTime)
			}
			_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", s.Version, state, at, s.Name)
		}
		return tw.Flush()

	case "version":
		v, err := m.Version(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, v)
		return err
	}
	return fmt.Errorf("unknown subcommand %q", sub)
}

func printResult(out io.Writer, r db.MigrationResult) {
	_, _ = fmt.Fprintf(out, "%-4s %s (%s)\n", r.Direction, r.Name, r.Duration.Round(time.Millisecond))
}
