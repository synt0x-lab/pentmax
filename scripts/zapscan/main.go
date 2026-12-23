//go:build integration

// Command zapscan runs the OWASP ZAP scans against a throw-away pentmax: the end-to-end server (built
// binary, MySQL container, strict CSP) with extra scan accounts that hold
// full sessions.
//
//   - baseline: passive scan of the internal and the portal app shell;
//   - internal: active API scan of the internal API from its OpenAPI
//     description, as an admin;
//   - portal: active API scan of the portal API, as a client.
//
// The OpenAPI copies given to ZAP leave out the operations that would end
// the scan's own session (sign-in, sign-out, password and second-factor
// changes); Go tests cover those. Reports go to -out (JSON, HTML and a
// Markdown summary). The exit status is 1 when ZAP reports a high-risk
// alert.
//
//	go run -tags integration ./scripts/zapscan -bin bin/pentmax
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
)

// image is the pinned ZAP image (2.17.0, built 2026-11-03).
const image = "ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"

// cookieName is session.CookieName.
const cookieName = "__Host-pentmax_session"

func main() {
	bin := flag.String("bin", "bin/pentmax", "path to the pentmax binary (task build)")
	port := flag.Int("port", 18090, "port of the scanned server")
	out := flag.String("out", "bin/zap", "directory for the reports")
	minutes := flag.Int("minutes", 30, "upper limit of each active scan in minutes")
	seedOnly := flag.Bool("seed-only", false, "seed the data, print the IDs and the seeding errors, and stop")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	high, err := run(ctx, *bin, *port, *out, *minutes, *seedOnly)
	stop()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "zapscan:", err)
		os.Exit(2)
	}
	if high {
		os.Exit(1)
	}
}

func run(ctx context.Context, bin string, port int, out string, minutes int, seedOnly bool) (bool, error) {
	out, err := filepath.Abs(out)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return false, err
	}
	sessionsFile := filepath.Join(out, "sessions.json")
	_ = os.Remove(sessionsFile)
	defer func() { _ = os.Remove(sessionsFile) }()

	logFile, err := os.Create(filepath.Join(out, "server.log")) //nolint:gosec // G304: the operator's -out directory.
	if err != nil {
		return false, err
	}
	defer func() { _ = logFile.Close() }()
	srvCtx, stopServer := context.WithCancel(ctx)
	defer stopServer()
	// A built binary, not `go run`: stopping `go run` leaves its child
	// running on Windows.
	e2eserver := filepath.Join(out, "e2eserver"+exeSuffix())
	build := exec.CommandContext(ctx, "go", "build", "-tags", "integration", "-o", e2eserver, "./scripts/e2eserver") //nolint:gosec // G204: fixed arguments.
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		return false, err
	}
	if err := portFree(ctx, port); err != nil {
		return false, err
	}
	//nolint:gosec // G204: test tooling; the arguments are the operator's flags, no shell.
	server := exec.CommandContext(srvCtx, e2eserver,
		"-addr", fmt.Sprintf("127.0.0.1:%d", port), "-bin", bin, "-sessions", sessionsFile,
		// Outbound mail on, so that the password reset routes are
		// scanned doing their real work rather than answering 404.
		"-mail-sink")
	server.Stdout, server.Stderr = logFile, logFile
	// The server context is already cancelled here; the kill needs its own.
	server.Cancel = func() error { return stopTree(context.WithoutCancel(ctx), server.Process) }
	server.WaitDelay = 30 * time.Second
	if err := server.Start(); err != nil {
		return false, err
	}
	defer func() { stopServer(); _ = server.Wait() }()

	local := fmt.Sprintf("http://127.0.0.1:%d", port)
	if err := waitReady(ctx, local+"/readyz", 5*time.Minute); err != nil {
		return false, fmt.Errorf("%w (see %s)", err, logFile.Name())
	}
	for _, p := range []string{"/api/internal/password-reset", "/api/portal/password-reset"} {
		if err := resetAvailable(ctx, local+p); err != nil {
			return false, err
		}
	}
	var tokens map[string]string
	b, err := os.ReadFile(sessionsFile) //nolint:gosec // G304: our own output directory.
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, &tokens); err != nil {
		return false, err
	}

	ids, seedLog := seed(ctx, local, tokens["admin"], tokens["client_id"])
	for _, l := range seedLog {
		fmt.Println("zapscan: seeding:", l)
	}
	if seedOnly {
		for k, v := range ids {
			fmt.Printf("zapscan: %s = %s\n", k, v)
		}
		return false, nil
	}

	// Docker Desktop forwards host.docker.internal to the host's loopback;
	// networkArgs does the same for the Docker Engine on Linux.
	target := fmt.Sprintf("http://host.docker.internal:%d", port)
	for _, s := range []struct{ spec, name, server string }{
		{"api/internal.openapi.yaml", "internal.yaml", target + "/api/internal"},
		{"api/portal.openapi.yaml", "portal.yaml", target + "/api/portal"},
	} {
		if err := scanSpec(s.spec, filepath.Join(out, s.name), s.server, ids); err != nil {
			return false, err
		}
	}

	scans := []scan{
		{name: "baseline-internal", args: []string{"zap-baseline.py", "-t", target + "/", "-j"}},
		{name: "baseline-portal", args: []string{"zap-baseline.py", "-t", target + "/portal/", "-j"}},
		{name: "internal", args: []string{"zap-api-scan.py", "-t", "/zap/wrk/internal.yaml", "-f", "openapi", "-T", fmt.Sprint(minutes)}, token: tokens["admin"]},
		{name: "portal", args: []string{"zap-api-scan.py", "-t", "/zap/wrk/portal.yaml", "-f", "openapi", "-T", fmt.Sprint(minutes)}, token: tokens["client"]},
	}
	var results []result
	for _, s := range scans {
		fmt.Printf("zapscan: %s …\n", s.name)
		start := time.Now()
		if err := s.run(ctx, out); err != nil {
			return false, fmt.Errorf("%s: %w", s.name, err)
		}
		r, err := readReport(filepath.Join(out, s.name+".json"))
		if err != nil {
			return false, fmt.Errorf("%s: %w", s.name, err)
		}
		r.scan, r.took = s.name, time.Since(start)
		results = append(results, r)
	}
	// The sessions must still be valid at the end, or the scans ran
	// anonymous after some point.
	for _, c := range []struct{ key, path string }{
		{"admin", "/api/internal/session"},
		{"client", "/api/portal/session"},
	} {
		k := c.key
		ok, err := sessionValid(ctx, local+c.path, tokens[k])
		if err != nil {
			return false, fmt.Errorf("checking the %s session: %w", k, err)
		}
		if !ok {
			return false, fmt.Errorf("the %s session did not survive the scan: the results are incomplete", k)
		}
	}
	fmt.Println("zapscan: the admin and client sessions are still valid")
	return writeSummary(filepath.Join(out, "summary.md"), results)
}

type scan struct {
	name  string
	args  []string
	token string
}

// networkArgs lets the scanner reach the server, which listens on the host's
// loopback only. The Docker Engine on Linux has no forwarding for that, so the
// container shares the host's network there; the server stays on loopback.
func networkArgs(goos string) []string {
	if goos != "linux" {
		return nil
	}
	return []string{"--network", "host", "--add-host", "host.docker.internal:127.0.0.1"}
}

func (s scan) run(ctx context.Context, out string) error {
	args := append([]string{"run", "--rm"}, networkArgs(runtime.GOOS)...)
	args = append(args, "-v", out+":/zap/wrk:rw", image)
	args = append(args, s.args...)
	args = append(args, "-J", s.name+".json", "-r", s.name+".html", "-I")
	if s.token != "" {
		// Every request carries the session cookie (ZAP replacer rule).
		args = append(args, "-z", strings.Join([]string{
			"-config replacer.full_list(0).description=session",
			"-config replacer.full_list(0).enabled=true",
			"-config replacer.full_list(0).matchtype=REQ_HEADER",
			"-config replacer.full_list(0).matchstr=Cookie",
			"-config replacer.full_list(0).regex=false",
			"-config replacer.full_list(0).replacement=" + cookieName + "=" + s.token,
		}, " "))
	}
	//nolint:gosec // G204: fixed image and arguments, no shell.
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	// -I: warnings do not fail; 1 still means a failure alert, which the
	// report shows. Higher codes are errors of the scan itself.
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return nil
	}
	return err
}

// scanSpec writes a copy of the OpenAPI description for ZAP: an absolute
// server URL, seeded IDs in the paths, and without the operations that would
// end the scan's session.
func scanSpec(src, dst, server string, ids seeded) error {
	b, err := os.ReadFile(src) //nolint:gosec // G304: a file of the repository.
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	doc["servers"] = []any{map[string]any{"url": server}}
	paths, _ := doc["paths"].(map[string]any)
	for p := range paths {
		if p == "/session" || p == "/session/password" || strings.HasPrefix(p, "/session/mfa") {
			delete(paths, p)
			continue
		}
		// Real IDs instead of literal parameters, and without the path
		// parameters they replace.
		if s := ids.substitute(p); s != p {
			paths[s] = withoutPathParams(paths[p], doc)
			delete(paths, p)
		}
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, out, 0o600)
}

// withoutPathParams drops the path parameters of a path item and of its
// operations, resolving references to components/parameters.
func withoutPathParams(item any, doc map[string]any) any {
	comps, _ := doc["components"].(map[string]any)
	params, _ := comps["parameters"].(map[string]any)
	isPath := func(p any) bool {
		m, _ := p.(map[string]any)
		if ref, ok := m["$ref"].(string); ok {
			c, _ := params[strings.TrimPrefix(ref, "#/components/parameters/")].(map[string]any)
			return c["in"] == "path"
		}
		return m["in"] == "path"
	}
	filter := func(m map[string]any) {
		list, ok := m["parameters"].([]any)
		if !ok {
			return
		}
		kept := []any{}
		for _, p := range list {
			if !isPath(p) {
				kept = append(kept, p)
			}
		}
		m["parameters"] = kept
	}
	m, ok := item.(map[string]any)
	if !ok {
		return item
	}
	filter(m)
	for _, method := range []string{"get", "put", "post", "delete", "patch"} {
		if op, ok := m[method].(map[string]any); ok {
			filter(op)
		}
	}
	return m
}

func waitReady(ctx context.Context, url string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("the server did not become ready")
}

// resetAvailable checks that the server offers password reset, i.e. that
// outbound mail is configured and the reset routes do their real work.
func resetAvailable(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var v struct {
		Available bool `json:"available"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil || !v.Available {
		return fmt.Errorf("GET %s: password reset not available (status %d): the scan would miss the reset routes", url, resp.StatusCode)
	}
	return nil
}

func sessionValid(ctx context.Context, url, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.AddCookie(&http.Cookie{Name: cookieName, Value: token}) //nolint:gosec // G124: a request cookie; the attributes belong to Set-Cookie.
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK, nil
}

// result is the alerts of one scan.
type result struct {
	scan   string
	took   time.Duration
	alerts []alert
}

type alert struct {
	Name      string `json:"name"`
	PluginID  string `json:"pluginid"`
	RiskCode  string `json:"riskcode"`
	RiskDesc  string `json:"riskdesc"`
	Count     string `json:"count"`
	Instances []struct {
		URI    string `json:"uri"`
		Method string `json:"method"`
	} `json:"instances"`
}

func readReport(path string) (result, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: our own output directory.
	if err != nil {
		return result{}, err
	}
	var rep struct {
		Site []struct {
			Alerts []alert `json:"alerts"`
		} `json:"site"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return result{}, err
	}
	var r result
	for _, s := range rep.Site {
		r.alerts = append(r.alerts, s.Alerts...)
	}
	sort.Slice(r.alerts, func(i, j int) bool {
		if r.alerts[i].RiskCode != r.alerts[j].RiskCode {
			return r.alerts[i].RiskCode > r.alerts[j].RiskCode
		}
		return r.alerts[i].Name < r.alerts[j].Name
	})
	return r, nil
}

func writeSummary(path string, results []result) (bool, error) {
	var b strings.Builder
	high := false
	b.WriteString("# ZAP scan summary\n\n")
	fmt.Fprintf(&b, "Image: `%s`\n\n", image)
	for _, r := range results {
		fmt.Fprintf(&b, "## %s (%s)\n\n", r.scan, r.took.Round(time.Second))
		if len(r.alerts) == 0 {
			b.WriteString("No alerts.\n\n")
			continue
		}
		b.WriteString("| Risk | Plugin | Alert | Instances | Example |\n|---|---|---|---|---|\n")
		for _, a := range r.alerts {
			if a.RiskCode == "3" {
				high = true
			}
			example := ""
			if len(a.Instances) > 0 {
				example = a.Instances[0].Method + " " + a.Instances[0].URI
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | `%s` |\n", a.RiskDesc, a.PluginID, a.Name, a.Count, example)
		}
		b.WriteString("\n")
	}
	fmt.Print(b.String())
	return high, os.WriteFile(path, []byte(b.String()), 0o600)
}
