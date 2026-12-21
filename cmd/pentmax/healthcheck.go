package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// healthcheckTimeout bounds the whole probe; container runtimes kill the
// probe anyway, but a bounded probe reports a clear reason.
const healthcheckTimeout = 5 * time.Second

// runHealthcheck probes GET /readyz of the local server and exits 0 only on
// 200. It exists because the distroless image has no shell or curl for a
// container HEALTHCHECK. The target is derived from
// server.listen_address of the same configuration `serve` uses, so the probe
// and the server cannot disagree about the port.
func runHealthcheck(ctx context.Context, args []string, e env) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $PENTMAX_CONFIG)")
	target := fs.String("url", "", "readiness URL to probe (default: derived from server.listen_address)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax healthcheck: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	u := *target
	if u == "" {
		cfg, err := loadConfigUnvalidated(*configFile, e.environ)
		if err != nil {
			printConfigError(e, err)
			return exitConfig
		}
		if u, err = readinessURL(cfg.Server.ListenAddress); err != nil {
			_, _ = fmt.Fprintln(e.stderr, "pentmax healthcheck:", err)
			return exitConfig
		}
	} else if err := checkLocalURL(u); err != nil {
		_, _ = fmt.Fprintln(e.stderr, "pentmax healthcheck:", err)
		return exitUsage
	}

	if err := probe(ctx, u); err != nil {
		_, _ = fmt.Fprintln(e.stderr, "pentmax healthcheck:", err)
		return exitError
	}
	return exitOK
}

// readinessURL turns a listen address into a loopback URL: an empty or
// unspecified host (":8080", "0.0.0.0:8080", "[::]:8080") becomes 127.0.0.1.
func readinessURL(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("server.listen_address %q: %w", listen, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/readyz", nil
}

// checkLocalURL restricts -url to plain HTTP so the probe can never be
// turned into a generic HTTP client.
func checkLocalURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return fmt.Errorf("-url must be an absolute http:// URL, got %q", raw)
	}
	return nil
}

func probe(ctx context.Context, target string) error {
	ctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return err
	}
	client := &http.Client{
		// A redirect from /readyz is never healthy.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", target, resp.StatusCode)
	}
	return nil
}
