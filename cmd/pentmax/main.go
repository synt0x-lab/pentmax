// Command pentmax is the Pentmax server and administration binary.
//
//	pentmax serve   [-config FILE]   run the HTTP server
//	pentmax migrate <up|down|status|version> [-config FILE] [-yes]
//	                                 manage database migrations
//	pentmax healthcheck [-config FILE] [-url URL]
//	                                 probe /readyz (container health checks)
//	pentmax admin   <create|set-password|unlock|mfa-reset|remove|end-sessions|list> [flags]
//	                                 user administration for operators
//	pentmax audit   verify [-config FILE]
//	                                 check the audit log hash chain
//	pentmax storage <status|rewrap> [-config FILE]
//	                                 file storage key management
//	pentmax mfa     <status|rewrap> [-config FILE]
//	                                 MFA secret key management
//	pentmax vault   <status|rewrap> [-config FILE]
//	                                 credential vault key management
//	pentmax renderer check [-config FILE]
//	                                 check the renderer container
//	pentmax retention plan [-config FILE]
//	                                 list engagements due for purge
//	pentmax backup  <create|verify|restore|keygen> [flags]
//	                                 encrypted backup and restore
//	pentmax version                 print version information
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"

	"github.com/synt0x-lab/pentmax/internal/buildinfo"
)

// Exit codes. exitConfig follows sysexits.h EX_CONFIG so that orchestration
// can distinguish configuration errors from runtime failures.
const (
	exitOK     = 0
	exitError  = 1
	exitUsage  = 2
	exitConfig = 78
)

const usage = `Usage: pentmax <command> [flags]

Commands:
  serve     Run the HTTP server
  migrate   Manage database migrations (up, down, status, version)
  healthcheck
            Probe the local server's /readyz (container health checks)
  admin     User administration (create, set-password, unlock, mfa-reset, remove, end-sessions, list)
  audit     Audit log integrity check (verify)
  storage   File storage key management (status, rewrap)
  mfa       MFA secret key management (status, rewrap)
  vault     Credential vault key management (status, rewrap)
  renderer  Check the connection to the renderer container (check)
  retention List the engagements due for the automatic purge (plan)
  backup    Encrypted backup and restore (create, verify, restore, keygen)
  smtp-forward
            Relay SMTP to mail.smtp_host (the Compose stack's mail egress)
  version   Print version information and exit
  help      Show this help

Run 'pentmax <command> -h' for command flags.
`

// env bundles the process environment so that commands are testable.
type env struct {
	stdin   io.Reader
	stdout  io.Writer
	stderr  io.Writer
	environ []string
	// readPassword prompts on the terminal and reads a line without echo.
	// Nil when standard input is not a terminal.
	readPassword func(prompt string) ([]byte, error)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	e := env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, environ: os.Environ()}
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		e.readPassword = func(prompt string) ([]byte, error) {
			_, _ = fmt.Fprint(os.Stderr, prompt)
			defer func() { _, _ = fmt.Fprintln(os.Stderr) }()
			return term.ReadPassword(fd)
		}
	}
	code := run(ctx, os.Args[1:], e)
	stop()
	os.Exit(code)
}

// run executes the command line and returns the process exit code. It never
// calls os.Exit so that it can be tested.
func run(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		return printUsage(e.stderr, exitUsage)
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		return runServe(ctx, rest, e)
	case "migrate":
		return runMigrate(ctx, rest, e)
	case "healthcheck":
		return runHealthcheck(ctx, rest, e)
	case "admin":
		return runAdmin(ctx, rest, e)
	case "audit":
		return runAudit(ctx, rest, e)
	case "storage":
		return runStorage(ctx, rest, e)
	case "mfa":
		return runMFA(ctx, rest, e)
	case "vault":
		return runVault(ctx, rest, e)
	case "renderer":
		return runRenderer(ctx, rest, e)
	case "retention":
		return runRetention(ctx, rest, e)
	case "backup":
		return runBackup(ctx, rest, e)
	case "smtp-forward":
		return runSMTPForward(ctx, rest, e)
	case "version", "--version", "-version":
		if len(rest) != 0 {
			return printUsage(e.stderr, exitUsage)
		}
		if _, err := fmt.Fprintln(e.stdout, "pentmax", buildinfo.Get()); err != nil {
			return exitError
		}
		return exitOK
	case "help", "--help", "-help", "-h":
		return printUsage(e.stdout, exitOK)
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax: unknown command %q\n\n", cmd)
		return printUsage(e.stderr, exitUsage)
	}
}

func printUsage(w io.Writer, code int) int {
	if _, err := io.WriteString(w, usage); err != nil {
		return exitError
	}
	return code
}
