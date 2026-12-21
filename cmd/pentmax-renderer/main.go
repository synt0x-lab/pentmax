// Command pentmax-renderer is the renderer service of the renderer
// container: it compiles bundles sent by pentmax with a pinned
// Typst binary and answers PDFs, and converts DOCX bundles with a pinned
// Pandoc binary.
//
//	pentmax-renderer serve          run the service (default)
//	pentmax-renderer healthcheck    probe the local /healthz (container health checks)
//	pentmax-renderer egress-probe   exit 0 only if no outside address is reachable
//	pentmax-renderer version        print version information
//
// Configuration comes only from the environment (RENDERER_*); the token only
// from the file named by RENDERER_TOKEN_FILE.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/synt0x-lab/pentmax/internal/buildinfo"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/renderer"
)

const (
	exitOK     = 0
	exitError  = 1
	exitUsage  = 2
	exitConfig = 78
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Environ(), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	if len(args) > 1 {
		_, _ = fmt.Fprintln(stderr, "pentmax-renderer: unexpected arguments")
		return exitUsage
	}
	switch cmd {
	case "serve":
		return serve(ctx, environ, stdout, stderr)
	case "healthcheck":
		cfg, err := loadConfig(environ, false)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "pentmax-renderer:", err)
			return exitConfig
		}
		if err := healthcheck(ctx, cfg.listen); err != nil {
			_, _ = fmt.Fprintln(stderr, "pentmax-renderer healthcheck:", err)
			return exitError
		}
		return exitOK
	case "egress-probe":
		return egressProbe(ctx, stdout)
	case "version":
		_, _ = fmt.Fprintln(stdout, "pentmax-renderer", buildinfo.Get())
		return exitOK
	default:
		_, _ = fmt.Fprintf(stderr, "pentmax-renderer: unknown command %q (serve, healthcheck, egress-probe, version)\n", cmd)
		return exitUsage
	}
}

// rendererConfig is the service's configuration.
type rendererConfig struct {
	listen    string
	token     config.Secret
	typst     string
	pandoc    string
	heap      string
	workDir   string
	timeout   time.Duration
	maxBundle int64
	maxOutput int64
	logLevel  slog.Level
}

// Environment variables. Unknown RENDERER_* variables are refused, like
// unknown PENTMAX_* variables in pentmax.
const (
	envListen    = "RENDERER_LISTEN_ADDRESS"
	envTokenFile = "RENDERER_TOKEN_FILE" //nolint:gosec // G101: the name of a variable, not a credential
	envTypst     = "RENDERER_TYPST"
	envPandoc    = "RENDERER_PANDOC"
	envHeap      = "RENDERER_PANDOC_MAX_HEAP"
	envWorkDir   = "RENDERER_WORK_DIR"
	envTimeout   = "RENDERER_TIMEOUT"
	envMaxBundle = "RENDERER_MAX_BUNDLE_BYTES"
	envMaxOutput = "RENDERER_MAX_OUTPUT_BYTES"
	envLogLevel  = "RENDERER_LOG_LEVEL"
)

var knownEnv = map[string]bool{
	envListen: true, envTokenFile: true, envTypst: true, envPandoc: true, envHeap: true, envWorkDir: true, envTimeout: true,
	envMaxBundle: true, envMaxOutput: true, envLogLevel: true,
}

// Limits of the configuration.
const (
	minTimeout = 5 * time.Second
	maxTimeout = 30 * time.Minute
	minBytes   = 1 << 20
	maxBytes   = 4 << 30
)

// loadConfig reads the configuration; full also loads and checks the token
// (the health check does not need it).
func loadConfig(environ []string, full bool) (rendererConfig, error) {
	cfg := rendererConfig{
		listen:    ":8090",
		typst:     "/usr/local/bin/typst",
		pandoc:    "/usr/local/bin/pandoc",
		heap:      "512m",
		workDir:   os.TempDir(),
		timeout:   2 * time.Minute,
		maxBundle: 256 << 20,
		maxOutput: 256 << 20,
		logLevel:  slog.LevelInfo,
	}
	env := map[string]string{}
	var errs []error
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, "RENDERER_") {
			continue
		}
		if !knownEnv[k] {
			errs = append(errs, fmt.Errorf("%s: unknown configuration environment variable", k))
			continue
		}
		env[k] = v
	}
	if v, ok := env[envListen]; ok {
		if _, _, err := net.SplitHostPort(v); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envListen, err))
		}
		cfg.listen = v
	}
	if v, ok := env[envTypst]; ok {
		cfg.typst = v
	}
	if v, ok := env[envPandoc]; ok {
		// Empty: no DOCX rendering; requests answer unsupported.
		cfg.pandoc = v
	}
	if v, ok := env[envHeap]; ok {
		if !renderer.HeapPattern.MatchString(v) {
			errs = append(errs, fmt.Errorf("%s: must be a size like 512m or 1g", envHeap))
		}
		cfg.heap = v
	}
	if v, ok := env[envWorkDir]; ok {
		cfg.workDir = v
	}
	if v, ok := env[envTimeout]; ok {
		d, err := time.ParseDuration(v)
		if err != nil || d < minTimeout || d > maxTimeout {
			errs = append(errs, fmt.Errorf("%s: must be a duration between %s and %s", envTimeout, minTimeout, maxTimeout))
		}
		cfg.timeout = d
	}
	for name, dst := range map[string]*int64{envMaxBundle: &cfg.maxBundle, envMaxOutput: &cfg.maxOutput} {
		if v, ok := env[name]; ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < minBytes || n > maxBytes {
				errs = append(errs, fmt.Errorf("%s: must be between %d and %d", name, int64(minBytes), int64(maxBytes)))
			}
			*dst = n
		}
	}
	if v, ok := env[envLogLevel]; ok {
		if err := cfg.logLevel.UnmarshalText([]byte(v)); err != nil {
			errs = append(errs, fmt.Errorf("%s: must be debug, info, warn or error", envLogLevel))
		}
	}
	if full {
		token, err := config.ReadSecretFile(env[envTokenFile])
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envTokenFile, err))
		} else if err := config.CheckSecret("renderer token", token); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envTokenFile, err))
		}
		cfg.token = token
	}
	return cfg, errors.Join(errs...)
}

func serve(ctx context.Context, environ []string, stdout, stderr io.Writer) int {
	cfg, err := loadConfig(environ, true)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "pentmax-renderer: invalid configuration:", err)
		return exitConfig
	}
	log := slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: cfg.logLevel}))
	typstVersion, err := renderer.TypstVersion(ctx, cfg.typst)
	if err != nil {
		log.ErrorContext(ctx, "Typst is not usable, refusing to start", slog.String("typst", cfg.typst), slog.String("error", err.Error()))
		return exitError
	}
	pandocVersion := ""
	if cfg.pandoc != "" {
		pandocVersion, err = renderer.PandocVersion(ctx, cfg.pandoc)
		if err != nil {
			log.ErrorContext(ctx, "Pandoc is not usable, refusing to start (set "+envPandoc+" empty to run without DOCX)",
				slog.String("pandoc", cfg.pandoc), slog.String("error", err.Error()))
			return exitError
		}
	}
	if st, err := os.Stat(cfg.workDir); err != nil || !st.IsDir() {
		log.ErrorContext(ctx, "work directory unusable, refusing to start", slog.String("work_dir", cfg.workDir))
		return exitError
	}
	svc := renderer.New(renderer.Options{
		Token: cfg.token, Typst: cfg.typst, TypstVersion: typstVersion, Version: buildinfo.Get().Version,
		Pandoc: cfg.pandoc, PandocVersion: pandocVersion, PandocMaxHeap: cfg.heap,
		WorkDir: cfg.workDir, Timeout: cfg.timeout, MaxBundleBytes: cfg.maxBundle, MaxOutputBytes: cfg.maxOutput, Log: log,
	})
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           http.MaxBytesHandler(svc, cfg.maxBundle+(1<<20)),
		ReadHeaderTimeout: 5 * time.Second,
		// The body of a large bundle and the render itself fit in here.
		ReadTimeout:    cfg.timeout + 5*time.Minute,
		WriteTimeout:   cfg.timeout + 10*time.Minute,
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 16 << 10,
		ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	log.InfoContext(ctx, "renderer ready", slog.String("listen_address", cfg.listen), slog.String("typst", typstVersion),
		slog.String("pandoc", pandocVersion), slog.String("pandoc_max_heap", cfg.heap),
		slog.Duration("timeout", cfg.timeout), slog.Int64("max_bundle_bytes", cfg.maxBundle),
		slog.Int64("max_output_bytes", cfg.maxOutput))
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		log.ErrorContext(ctx, "renderer failed", slog.String("error", err.Error()))
		return exitError
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown) //nolint:contextcheck // the serve context is already cancelled
	return exitOK
}

func healthcheck(ctx context.Context, listen string) error {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+render.PathHealth, http.NoBody)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("answered %d", resp.StatusCode)
	}
	return nil
}

// egressTargets are addresses that must be unreachable from the renderer:
// public anycast resolvers by IP (no DNS needed), Typst's package server
// and the database by name.
var egressTargets = []string{"1.1.1.1:443", "8.8.8.8:53", "packages.typst.org:443", "mysql:3306"}

// egressProbe exits 0 only if no target can be reached. It is run inside
// the container by `task compose:verify` (composecheck): the image has no
// shell or network tools.
func egressProbe(ctx context.Context, stdout io.Writer) int {
	code := exitOK
	for _, t := range egressTargets {
		dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, err := (&net.Dialer{}).DialContext(dctx, "tcp", t)
		cancel()
		if err == nil {
			_ = conn.Close()
			_, _ = fmt.Fprintf(stdout, "REACHABLE %s\n", t)
			code = exitError
			continue
		}
		_, _ = fmt.Fprintf(stdout, "unreachable %s\n", t)
	}
	return code
}
