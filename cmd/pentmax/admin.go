package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/logging"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
)

const adminUsage = `Usage: pentmax admin <subcommand> [flags]

Administrative tasks for operators with access to the server.
Uses the application database account; actions are audited with source
"cli". There are no default credentials: create the first admin with
'admin create'.

Subcommands:
  create        Create a user (default role: admin)
  set-password  Set a user's password, clear the lockout and revoke all
                sessions (account recovery)
  unlock        Clear a user's sign-in lockout
  mfa-reset     Delete a user's second factors and recovery codes and revoke
                all sessions; the user sets up a new factor at the next
                sign-in (lost device without recovery codes)
  remove        Remove a deactivated internal account for good: anonymize it,
                delete its password, second factors and sessions and take it
                off every team. Cannot be undone; needs -yes.
                Portal accounts are removed by revoking their portal access.
  end-sessions  End the sessions of one account (-email) or of every account
                (-all -yes) and, with -tokens, revoke their API tokens.
                Passwords and second factors stay: the emergency stop after
                a suspected compromise
  list          List all users

Flags:
  -config FILE      path to the YAML configuration file (default: $PENTMAX_CONFIG)
  -email ADDRESS    the user's e-mail address (create, set-password, unlock,
                    mfa-reset, remove, end-sessions)
  -all              every account (end-sessions; needs -yes)
  -tokens           also revoke API tokens (end-sessions)
  -name NAME        display name (create)
  -role ROLE        admin | pentester (create; default admin). Portal (client)
                    accounts are created from client contacts, not here.
  -temporary        the user must change the password at the next sign-in
                    (create, set-password)
  -password-stdin   read the password from the first line of standard input
                    instead of prompting
  -yes              confirm an irreversible removal (remove) or ending the
                    sessions of every account (end-sessions -all)

Passwords are never accepted as command-line arguments (they would end up
in shell history and process listings). Without -password-stdin the password
is prompted for twice on the terminal without echo.

Examples:
  docker compose -f deploy/compose.yaml exec -it pentmax \
      pentmax admin create -email admin@example.com -name "Ada Admin"
  printf '%s\n' "$PASSWORD" | pentmax admin set-password -email ada@example.com -password-stdin
  docker compose -f deploy/compose.yaml exec pentmax pentmax admin end-sessions -all -tokens -yes
`

// maxPasswordInput bounds what is read from stdin for a password.
const maxPasswordInput = 4096

// errPasswordMismatch: the two prompted passwords differ.
var errPasswordMismatch = errors.New("the passwords do not match")

// runAdmin implements `pentmax admin`.
func runAdmin(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, adminUsage)
		return exitUsage
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "create", "set-password", "unlock", "mfa-reset", "remove", "end-sessions", "list":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, adminUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax admin: unknown subcommand %q\n\n%s", sub, adminUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("admin "+sub, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	email := fs.String("email", "", "the user's e-mail address")
	name := fs.String("name", "", "display name (create)")
	// The default role of a created account, not an access decision; the CLI
	// runs inside the container, whose access is the root of trust.
	role := fs.String("role", string(identity.RoleAdmin), "admin | pentester (create)") // nosemgrep: pentmax.go.permission-check-outside-policy
	temporary := fs.Bool("temporary", false, "the user must change the password at the next sign-in")
	passwordStdin := fs.Bool("password-stdin", false, "read the password from standard input")
	yes := fs.Bool("yes", false, "confirm an irreversible removal (remove) or ending every session (end-sessions -all)")
	all := fs.Bool("all", false, "every account (end-sessions)")
	tokens := fs.Bool("tokens", false, "also revoke API tokens (end-sessions)")
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax admin %s: unexpected arguments: %s\n", sub, strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if sub == "remove" && !*yes {
		_, _ = fmt.Fprintf(e.stderr, "pentmax admin remove: removal cannot be undone; confirm with -yes\n")
		return exitUsage
	}
	if sub == "end-sessions" && *all && !*yes {
		_, _ = fmt.Fprintf(e.stderr, "pentmax admin end-sessions: -all signs every user out; confirm with -yes\n")
		return exitUsage
	}
	if msg := checkAdminFlags(sub, fs, *email, *name); msg != "" {
		_, _ = fmt.Fprintf(e.stderr, "pentmax admin %s: %s\n", sub, msg)
		return exitUsage
	}
	// Internal roles only: portal accounts belong to a client through a
	// contact and are created by invitation. Input validation of
	// the account to create, not an access decision about the operator.
	userRole, okRole := identity.ParseRole(*role)
	if !okRole || !identity.SurfaceInternal.Allows(userRole) { // nosemgrep: pentmax.go.permission-check-outside-policy
		_, _ = fmt.Fprintf(e.stderr, "pentmax admin %s: invalid -role %q (admin or pentester; portal accounts are created from client contacts)\n", sub, *role)
		return exitUsage
	}

	// Read the password before touching the database, so a typo never
	// leaves a half-done operation.
	var password string
	if sub == "create" || sub == "set-password" {
		var err error
		if password, err = readNewPassword(e, *passwordStdin); err != nil {
			_, _ = fmt.Fprintf(e.stderr, "pentmax admin %s: %v\n", sub, err)
			return exitUsage
		}
	}

	cfg, err := loadConfig(*configFile, e.environ, config.PurposeAdmin)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	svc, closeDB, err := openUserAdmin(ctx, cfg, e)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax admin %s: %v\n", sub, err)
		return exitError
	}
	defer closeDB()

	actor := useradmin.Actor{Source: audit.SourceCLI}
	switch sub {
	case "create":
		err = adminCreate(ctx, e, svc, actor, useradmin.NewUser{
			Email: *email, DisplayName: *name, Role: userRole, Password: password, Temporary: *temporary,
		})
	case "set-password":
		err = adminSetPassword(ctx, e, svc, actor, *email, password, *temporary)
	case "unlock":
		err = adminUnlock(ctx, e, svc, actor, *email)
	case "mfa-reset":
		err = adminMFAReset(ctx, e, svc, actor, *email)
	case "remove":
		err = adminRemove(ctx, e, svc, actor, *email)
	case "end-sessions":
		err = adminEndSessions(ctx, e, svc, actor, *email, *all, *tokens)
	case "list":
		err = adminList(ctx, e, svc)
	}
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "pentmax admin %s: %s\n", sub, describeAdminError(err))
		return exitError
	}
	return exitOK
}

// checkAdminFlags returns a usage error for flags that are missing or do
// not apply to sub.
func checkAdminFlags(sub string, fs *flag.FlagSet, email, name string) string {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	allowed := map[string][]string{
		"create":       {"config", "email", "name", "role", "temporary", "password-stdin"},
		"set-password": {"config", "email", "temporary", "password-stdin"},
		"unlock":       {"config", "email"},
		"mfa-reset":    {"config", "email"},
		"remove":       {"config", "email", "yes"},
		"end-sessions": {"config", "email", "all", "tokens", "yes"},
		"list":         {"config"},
	}[sub]
	for f := range set {
		if !slices.Contains(allowed, f) {
			return "-" + f + " is not valid for this subcommand"
		}
	}
	if sub == "end-sessions" {
		if set["all"] == (email != "") {
			return "give either -email or -all"
		}
		if set["yes"] && !set["all"] {
			return "-yes is only needed with -all"
		}
		return ""
	}
	if sub != "list" && email == "" {
		return "-email is required"
	}
	if sub == "create" && name == "" {
		return "-name is required"
	}
	return ""
}

// readNewPassword reads a password from stdin (fromStdin) or prompts for it
// twice without echo. It refuses to read a password from a non-terminal
// without -password-stdin, so that piping is always explicit.
func readNewPassword(e env, fromStdin bool) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(io.LimitReader(e.stdin, maxPasswordInput)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("reading password from stdin: %w", err)
		}
		pw := strings.TrimRight(line, "\r\n")
		if pw == "" {
			return "", errors.New("no password on stdin")
		}
		return pw, nil
	}
	if e.readPassword == nil {
		return "", errors.New("standard input is not a terminal; use -password-stdin")
	}
	first, err := e.readPassword("New password: ")
	if err != nil {
		return "", fmt.Errorf("reading password: %w", err)
	}
	second, err := e.readPassword("Repeat password: ")
	if err != nil {
		return "", fmt.Errorf("reading password: %w", err)
	}
	if !bytes.Equal(first, second) {
		return "", errPasswordMismatch
	}
	if len(first) == 0 {
		return "", errors.New("empty password")
	}
	return string(first), nil
}

// openUserAdmin connects with the application account, refuses to work on
// a schema this binary does not know, and builds the service. Audit events
// go to the audit table and are forwarded to stderr as JSON
// according to audit.forward.
func openUserAdmin(ctx context.Context, cfg config.Config, e env) (*useradmin.Service, func(), error) {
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
	auditLog, err := logging.New(e.stderr, logging.FormatJSON, slog.LevelInfo)
	if err != nil {
		closeDB()
		return nil, nil, err
	}
	keys, err := audit.KeyringFromConfig(cfg.Audit.Keys)
	if err != nil {
		closeDB()
		return nil, nil, err
	}
	auditRec := audit.New(audit.Options{
		DB: pool, Keys: keys, Log: auditLog, Forward: cfg.Audit.Forward == config.AuditForwardLog,
	})
	authn := auth.NewService(auth.Options{DB: pool, Hasher: auth.NewHasher(), Audit: auditRec, Log: auditLog})
	return useradmin.New(useradmin.Options{DB: pool, Auth: authn, Audit: auditRec}), closeDB, nil
}

func adminCreate(ctx context.Context, e env, svc *useradmin.Service, a useradmin.Actor, u useradmin.NewUser) error {
	created, err := svc.Create(ctx, a, u)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "created %s (%s, id %s)\n", created.Email, created.Role, created.ID)
	if err == nil && u.Temporary {
		_, err = fmt.Fprintln(e.stdout, "the password must be changed at the first sign-in")
	}
	return err
}

func adminSetPassword(ctx context.Context, e env, svc *useradmin.Service, a useradmin.Actor, email, password string, temporary bool) error {
	uid, err := svc.IDByEmail(ctx, email)
	if err != nil {
		return err
	}
	u, err := svc.SetPassword(ctx, a, uid, password, temporary)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "password set for %s; lockout cleared; all sessions revoked\n", u.Email)
	if err == nil && temporary {
		_, err = fmt.Fprintln(e.stdout, "the password must be changed at the next sign-in")
	}
	return err
}

func adminUnlock(ctx context.Context, e env, svc *useradmin.Service, a useradmin.Actor, email string) error {
	uid, err := svc.IDByEmail(ctx, email)
	if err != nil {
		return err
	}
	u, err := svc.Unlock(ctx, a, uid)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "unlocked %s\n", u.Email)
	return err
}

func adminMFAReset(ctx context.Context, e env, svc *useradmin.Service, a useradmin.Actor, email string) error {
	uid, err := svc.IDByEmail(ctx, email)
	if err != nil {
		return err
	}
	u, err := svc.ResetMFA(ctx, a, uid)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "second factors of %s removed; all sessions revoked; a new factor is set up at the next sign-in\n", u.Email)
	return err
}

// adminRemove removes the account with the typed address; the address is
// also the confirmation (useradmin.Service.Remove).
func adminRemove(ctx context.Context, e env, svc *useradmin.Service, a useradmin.Actor, email string) error {
	uid, err := svc.IDByEmail(ctx, email)
	if err != nil {
		return err
	}
	u, err := svc.Remove(ctx, a, uid, email)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "removed account %s; it is now %s\n", u.ID, u.Email)
	return err
}

// adminEndSessions ends the sessions (and with tokens the API tokens) of one
// account or, with all, of every account.
func adminEndSessions(ctx context.Context, e env, svc *useradmin.Service, a useradmin.Actor, email string, all, tokens bool) error {
	var ended useradmin.Ended
	who := "every account"
	if all {
		var err error
		if ended, err = svc.EndAllSessions(ctx, a, tokens); err != nil {
			return err
		}
	} else {
		uid, err := svc.IDByEmail(ctx, email)
		if err != nil {
			return err
		}
		if ended, err = svc.EndSessions(ctx, a, uid, tokens); err != nil {
			return err
		}
		who = email
	}
	msg := fmt.Sprintf("ended %d sessions of %s", ended.Sessions, who)
	if tokens {
		msg += fmt.Sprintf("; revoked %d API tokens", ended.Tokens)
	}
	_, err := fmt.Fprintln(e.stdout, msg+"; passwords and second factors are unchanged")
	return err
}

func adminList(ctx context.Context, e env, svc *useradmin.Service) error {
	users, err := svc.List(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "EMAIL\tNAME\tROLE\tSTATUS\tLAST SIGN-IN (UTC)")
	for _, u := range users {
		last := "-"
		if u.LastLoginAt != nil {
			last = u.LastLoginAt.UTC().Format(time.DateTime)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", u.Email, u.DisplayName, u.Role, userStatus(u), last)
	}
	return tw.Flush()
}

func userStatus(u useradmin.User) string {
	var s []string
	if u.RemovedAt != nil {
		return "removed"
	}
	if !u.Active() {
		s = append(s, "deactivated")
	} else {
		s = append(s, "active")
	}
	if u.LockedUntil != nil {
		s = append(s, "locked until "+u.LockedUntil.UTC().Format(time.DateTime))
	}
	if u.MustChangePassword {
		s = append(s, "must change password")
	}
	if !u.HasPassword {
		s = append(s, "no password")
	}
	if !u.HasMFA {
		s = append(s, "no second factor")
	}
	return strings.Join(s, ", ")
}

// describeAdminError turns service errors into operator messages. Policy
// violations list the rules; nothing echoes the password.
func describeAdminError(err error) string {
	var pe *auth.PolicyError
	switch {
	case errors.As(err, &pe):
		return "the password does not meet the policy: " + strings.Join(pe.Violations, ", ") +
			fmt.Sprintf(" (at least %d characters, not a common password, not built from the e-mail address)", auth.MinPasswordLength)
	case errors.Is(err, useradmin.ErrNotFound):
		return "no user with this e-mail address"
	case errors.Is(err, useradmin.ErrActive):
		return "the account is active; deactivate it first"
	case errors.Is(err, useradmin.ErrOwnsEngagements):
		return "the account owns engagements; choose another owner first"
	case errors.Is(err, useradmin.ErrPortalAccount):
		return "this is a portal account; revoke its portal access at its client contact"
	case errors.Is(err, useradmin.ErrRemoved):
		return "the account was removed already"
	default:
		return err.Error()
	}
}
