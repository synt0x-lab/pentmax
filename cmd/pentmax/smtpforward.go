package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/logging"
	"github.com/synt0x-lab/pentmax/internal/smtpforward"
)

// runSMTPForward runs the SMTP forwarder of the Compose stack: a
// TCP relay to mail.smtp_host:mail.smtp_port, the only destination. Without
// mail.smtp_host it idles until stopped, so that the stack runs the same
// with and without mail.
//
// Its health is reported on a separate loopback HTTP address
// (-health-listen, probed by `pentmax healthcheck -url`): a probe of the
// relay port would open a connection to the SMTP server each time.
func runSMTPForward(ctx context.Context, args []string, e env) int {
	fs := flag.NewFlagSet("smtp-forward", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	listen := fs.String("listen", ":2525", "address to accept pentmax's connections on")
	healthListen := fs.String("health-listen", "127.0.0.1:2526",
		"loopback address of the readiness endpoint GET /readyz for the container health check (empty: none)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax smtp-forward: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if err := checkLoopback(*healthListen); err != nil {
		_, _ = fmt.Fprintln(e.stderr, "pentmax smtp-forward:", err)
		return exitUsage
	}
	cfg, err := loadConfigUnvalidated(*configFile, e.environ)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	level, err := logging.ParseLevel(cfg.Log.Level)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	log, err := logging.New(e.stdout, logging.Format(cfg.Log.Format), level)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	if !cfg.Mail.Enabled() {
		stop, err := serveReadiness(ctx, *healthListen)
		if err != nil {
			log.ErrorContext(ctx, "cannot listen", slog.String("listen_address", *healthListen), slog.String("error", err.Error()))
			return exitError
		}
		defer stop()
		log.InfoContext(ctx, "mail is not configured (mail.smtp_host); the SMTP forwarder idles")
		<-ctx.Done()
		return exitOK
	}
	if err := cfg.Validate(config.PurposeSMTPForward); err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listen)
	if err != nil {
		log.ErrorContext(ctx, "cannot listen", slog.String("listen_address", *listen), slog.String("error", err.Error()))
		return exitError
	}
	// Ready once the relay accepts connections.
	stop, err := serveReadiness(ctx, *healthListen)
	if err != nil {
		_ = ln.Close()
		log.ErrorContext(ctx, "cannot listen", slog.String("listen_address", *healthListen), slog.String("error", err.Error()))
		return exitError
	}
	defer stop()
	upstream := net.JoinHostPort(cfg.Mail.SMTPHost, strconv.Itoa(cfg.Mail.SMTPPort))
	log.InfoContext(ctx, "smtp forwarder ready", slog.String("listen_address", *listen), slog.String("upstream", upstream))
	if err := smtpforward.Serve(ctx, ln, smtpforward.Options{Upstream: upstream, Log: log}); err != nil {
		log.ErrorContext(ctx, "smtp forwarder failed", slog.String("error", err.Error()))
		return exitError
	}
	return exitOK
}

// checkLoopback accepts an empty address or host:port with a loopback IP:
// the readiness endpoint must not be reachable from the mail networks.
func checkLoopback(addr string) error {
	if addr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("-health-listen %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("-health-listen %q: the host must be a loopback address", addr)
	}
	return nil
}

// serveReadiness answers GET /readyz with 200 on addr until stop is called
// or ctx ends. An empty addr serves nothing.
func serveReadiness(ctx context.Context, addr string) (stop func(), err error) {
	if addr == "" {
		return func() {}, nil
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// Not a pentmax route: one fixed answer on a loopback address of the
	// forwarder's own container, with no data and no user to authorize, so
	// the access policies of internal/server.Router do not apply.
	mux := http.NewServeMux() // nosemgrep: pentmax.go.route-outside-registry
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}, nil
}
