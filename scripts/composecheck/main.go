// Command composecheck verifies a running `prod` Compose stack:
// health, container hardening as configured *and* as observed at runtime,
// network isolation, the HTTPS path through Caddy, that pentmax sees the
// real client address behind Caddy (trusted proxies), and that
// the renderer has no route anywhere but works from pentmax.
// Settings that are allowed but weaken the stack are warnings: they are
// printed and counted, and do not fail the check.
//
//	go run ./scripts/composecheck [-compose deploy/compose.yaml] [-https-port 443]
//
// Used by `task compose:verify` locally and in CI. It talks to Docker only
// through the docker CLI and needs no tools inside the containers (the
// pentmax image has no shell).
package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/server"
)

// Expected runtime users per service (uid of PID 1's process tree).
var wantUID = map[string]string{
	"caddy": "65532", "pentmax": "65532", "migrate": "65532", "mysql": "999", "renderer": "65532", "smtp-forward": "65532",
}

// Services that must be running and healthy; migrate must have exited 0.
var longRunning = []string{"caddy", "pentmax", "mysql", "renderer", "smtp-forward"}

// noHealthCheck lists long-running services without a health check: they
// must be running. Every service has one now (the SMTP forwarder since its
// loopback readiness endpoint); the map stays for future exceptions.
var noHealthCheck = map[string]bool{}

// egressNetwork is the only network besides caddy's with a route out; only
// the SMTP forwarder may sit on it.
const egressNetwork = "_mail-egress"

// Containers with a shell, used for an active write probe on the root
// filesystem (pentmax and caddy are distroless and checked via their
// configuration).
var writeProbe = map[string]bool{"mysql": true}

type checker struct {
	compose string
	failed  int
	warned  int
}

func (c *checker) ok(format string, args ...any) { fmt.Printf("  ok    "+format+"\n", args...) }
func (c *checker) fail(format string, args ...any) {
	c.failed++
	fmt.Printf("  FAIL  "+format+"\n", args...)
}

func (c *checker) warn(format string, args ...any) {
	c.warned++
	fmt.Printf("  WARN  "+format+"\n", args...)
}

func (c *checker) check(cond bool, format string, args ...any) {
	if cond {
		c.ok(format, args...)
	} else {
		c.fail(format, args...)
	}
}

func main() {
	composeFile := flag.String("compose", "deploy/compose.yaml", "Compose file of the stack")
	httpsPort := flag.Int("https-port", envInt("PENTMAX_HTTPS_PORT", 443), "published HTTPS port of caddy")
	flag.Parse()

	os.Exit(run(*composeFile, *httpsPort))
}

func run(composeFile string, httpsPort int) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	c := &checker{compose: composeFile}
	if err := c.run(ctx, httpsPort); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "composecheck:", err)
		return 1
	}
	if c.warned > 0 {
		fmt.Printf("\n%d warning(s): see the hardening guide's go-live checklist\n", c.warned)
	}
	if c.failed > 0 {
		fmt.Printf("\n%d check(s) failed\n", c.failed)
		return 1
	}
	fmt.Println("\nall checks passed")
	return 0
}

// psEntry is one line of `docker compose ps --format json`.
type psEntry struct {
	Name, Service, State string
}

// inspectInfo is the subset of `docker inspect` we verify.
type inspectInfo struct {
	Name   string
	Config struct {
		User string
		Env  []string
	}
	State struct {
		Status   string
		ExitCode int
		Health   *struct{ Status string }
	}
	HostConfig struct {
		ReadonlyRootfs bool
		Privileged     bool
		CapAdd         []string
		CapDrop        []string
		SecurityOpt    []string
		PortBindings   map[string][]struct{ HostIP, HostPort string }
		Memory         int64
		NanoCPUs       int64
		PidsLimit      *int64
	}
	NetworkSettings struct {
		Networks map[string]struct{ IPAddress string }
	}
}

type networkInfo struct {
	Name     string
	Internal bool
	IPAM     struct {
		Config []struct{ Subnet string }
	}
}

func (c *checker) run(ctx context.Context, httpsPort int) error {
	out, err := c.docker(ctx, "compose", "-f", c.compose, "--profile", "prod", "ps", "-a", "--format", "json")
	if err != nil {
		return err
	}
	containers := map[string]string{} // service -> container name
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var e psEntry
		if err := dec.Decode(&e); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return fmt.Errorf("parsing docker compose ps: %w", err)
		}
		containers[e.Service] = e.Name
	}

	fmt.Println("containers")
	infos := map[string]inspectInfo{}
	for svc := range wantUID {
		name, ok := containers[svc]
		if !ok {
			c.fail("%s: no container (is the prod stack up?)", svc)
			continue
		}
		raw, err := c.docker(ctx, "inspect", name)
		if err != nil {
			return err
		}
		var list []inspectInfo
		if err := json.Unmarshal(raw, &list); err != nil {
			return fmt.Errorf("parsing docker inspect %s: %w", name, err)
		}
		if len(list) != 1 {
			return fmt.Errorf("docker inspect %s returned %d entries", name, len(list))
		}
		infos[svc] = list[0]
		c.checkContainer(ctx, svc, name, list[0])
	}

	fmt.Println("networks")
	c.checkNetworks(ctx, infos)

	fmt.Println("internal application exposure")
	if caddy, ok := infos["caddy"]; ok {
		raw := envValue(caddy.Config.Env, "PENTMAX_INTERNAL_ALLOW")
		if openToAll(raw) {
			c.warn("PENTMAX_INTERNAL_ALLOW %q admits every address: restrict the internal application to your ranges (hardening guide, section 3)", raw)
		} else {
			c.ok("internal application limited to %q", raw)
		}
	}

	fmt.Println("renderer isolation")
	c.checkRenderer(ctx, containers, infos)

	fmt.Println("https via caddy")
	client, base := c.checkHTTPS(ctx, containers["caddy"], httpsPort)

	fmt.Println("client address behind caddy")
	if client == nil {
		c.fail("skipped: no verified HTTPS client")
		return nil
	}
	c.checkClientIP(ctx, client, base, containers["pentmax"], infos)
	return nil
}

func (c *checker) checkContainer(ctx context.Context, svc, name string, in inspectInfo) {
	hc := in.HostConfig
	user := in.Config.User
	c.check(user != "" && user != "root" && !strings.HasPrefix(user, "0:") && user != "0",
		"%s: configured user %q is not root", svc, user)
	c.check(hc.ReadonlyRootfs, "%s: read-only root filesystem", svc)
	c.check(!hc.Privileged, "%s: not privileged", svc)
	c.check(slices.ContainsFunc(hc.CapDrop, func(s string) bool { return strings.EqualFold(s, "ALL") }),
		"%s: drops all capabilities", svc)
	c.check(len(hc.CapAdd) == 0, "%s: adds no capabilities (%v)", svc, hc.CapAdd)
	c.check(slices.ContainsFunc(hc.SecurityOpt, func(s string) bool { return strings.HasPrefix(s, "no-new-privileges") }),
		"%s: no-new-privileges", svc)
	c.check(hc.Memory > 0 && hc.NanoCPUs > 0 && hc.PidsLimit != nil && *hc.PidsLimit > 0,
		"%s: memory, CPU and PID limits set", svc)

	if !slices.Contains(longRunning, svc) {
		c.check(in.State.Status == "exited" && in.State.ExitCode == 0,
			"%s: completed successfully (%s, exit %d)", svc, in.State.Status, in.State.ExitCode)
		return
	}
	if noHealthCheck[svc] {
		c.check(in.State.Status == "running", "%s: running", svc)
	} else {
		c.check(in.State.Health != nil && in.State.Health.Status == "healthy", "%s: healthy", svc)
	}

	// Observed, not just configured: every process runs with the expected uid.
	out, err := c.docker(ctx, "top", name, "-o", "pid,uid,comm")
	if err != nil {
		c.fail("%s: docker top: %v", svc, err)
	} else {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")[1:]
		allOK := len(lines) > 0
		for _, l := range lines {
			if f := strings.Fields(l); len(f) < 2 || f[1] != wantUID[svc] {
				allOK = false
			}
		}
		c.check(allOK, "%s: all %d process(es) run as uid %s", svc, len(lines), wantUID[svc])
	}

	if writeProbe[svc] {
		_, err := c.docker(ctx, "exec", name, "sh", "-c", "touch /etc/pentmax-write-probe")
		c.check(err != nil, "%s: writing to the root filesystem is refused", svc)
	}
}

func (c *checker) checkNetworks(ctx context.Context, infos map[string]inspectInfo) {
	internal := map[string]bool{}
	for svc, in := range infos {
		for netName := range in.NetworkSettings.Networks {
			if _, seen := internal[netName]; seen {
				continue
			}
			raw, err := c.docker(ctx, "network", "inspect", netName)
			if err != nil {
				c.fail("network %s: %v", netName, err)
				continue
			}
			var list []networkInfo
			if err := json.Unmarshal(raw, &list); err != nil || len(list) != 1 {
				c.fail("network %s: cannot parse inspect output", netName)
				continue
			}
			internal[netName] = list[0].Internal
		}
		if svc == "caddy" {
			continue
		}
		// Everything except caddy sits only on internal networks: no egress.
		// The SMTP forwarder alone has the mail egress network besides its
		// internal one; it connects only to the configured SMTP server.
		for netName := range in.NetworkSettings.Networks {
			if svc == "smtp-forward" && strings.HasSuffix(netName, egressNetwork) {
				c.ok("%s: network %s is its egress (SMTP server only)", svc, netName)
				continue
			}
			c.check(internal[netName], "%s: network %s is internal (no egress)", svc, netName)
		}
		published := 0
		for _, b := range in.HostConfig.PortBindings {
			published += len(b)
		}
		c.check(published == 0, "%s: publishes no ports", svc)
	}
}

// checkRenderer verifies the renderer's isolation from inside:
// it sits on one internal network shared only with pentmax, cannot open a
// connection to the internet or the database, and pentmax can render
// through it with the configured token.
func (c *checker) checkRenderer(ctx context.Context, containers map[string]string, infos map[string]inspectInfo) {
	renderer, ok := infos["renderer"]
	if !ok {
		c.fail("renderer: not inspected")
		return
	}
	var nets []string
	for n := range renderer.NetworkSettings.Networks {
		nets = append(nets, n)
	}
	c.check(len(nets) == 1, "renderer: on exactly one network (%v)", nets)
	for svc, in := range infos {
		if svc == "renderer" || svc == "pentmax" {
			continue
		}
		for n := range in.NetworkSettings.Networks {
			c.check(!slices.Contains(nets, n), "renderer: does not share network %s with %s", n, svc)
		}
	}
	// The image has no shell or network tools; the renderer binary probes.
	out, err := c.docker(ctx, "exec", containers["renderer"], "/usr/local/bin/pentmax-renderer", "egress-probe")
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			c.check(strings.HasPrefix(line, "unreachable "), "renderer: %s", line)
		}
	}
	c.check(err == nil, "renderer: no outside address reachable")
	// End to end from pentmax: token, versions, a self-test render.
	out, err = c.docker(ctx, "exec", containers["pentmax"], "/usr/local/bin/pentmax", "renderer", "check")
	c.check(err == nil && strings.Contains(string(out), "OK: self-test rendered"),
		"pentmax renderer check: %s", strings.TrimSpace(string(out)))
}

// checkHTTPS checks the HTTPS path through Caddy. It returns the verifying
// client and base URL for further checks, or a nil client.
func (c *checker) checkHTTPS(ctx context.Context, caddy string, port int) (*http.Client, string) {
	if caddy == "" {
		c.fail("caddy container missing")
		return nil, ""
	}
	// Trust exactly Caddy's internal CA root (localhost deployments); the
	// TLS verification itself stays on.
	// The image has no shell or cat; `docker cp ... -` streams a tar archive.
	archive, err := c.docker(ctx, "cp", caddy+":/data/caddy/pki/authorities/local/root.crt", "-")
	if err != nil {
		c.fail("reading caddy's internal CA root: %v", err)
		return nil, ""
	}
	tr := tar.NewReader(bytes.NewReader(archive))
	if _, err := tr.Next(); err != nil {
		c.fail("reading caddy's internal CA root: %v", err)
		return nil, ""
	}
	pemBytes, err := io.ReadAll(io.LimitReader(tr, 1<<20))
	if err != nil {
		c.fail("reading caddy's internal CA root: %v", err)
		return nil, ""
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		c.fail("caddy's internal CA root is not valid PEM")
		return nil, ""
	}
	base := "https://localhost:" + strconv.Itoa(port)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			// Resolve localhost to IPv4 loopback; Docker Desktop publishes there.
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, p, _ := net.SplitHostPort(addr)
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", p))
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	type want struct {
		path, contentType string
		status            int
		csp               string
	}
	for _, w := range []want{
		{path: "/", status: 200, contentType: "text/html", csp: server.SPACSP},
		{path: "/portal/", status: 200, contentType: "text/html", csp: server.SPACSP},
		{path: "/readyz", status: 200, contentType: "application/json"},
		{path: "/api/internal/session", status: 401, contentType: "application/problem+json"},
	} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+w.path, http.NoBody)
		resp, err := client.Do(req)
		if err != nil {
			c.fail("GET %s: %v", w.path, err)
			continue
		}
		_ = resp.Body.Close()
		h := resp.Header
		c.check(resp.StatusCode == w.status && strings.HasPrefix(h.Get("Content-Type"), w.contentType),
			"GET %s -> %d %s", w.path, resp.StatusCode, h.Get("Content-Type"))
		if w.csp != "" {
			c.check(h.Get("Content-Security-Policy") == w.csp, "GET %s: SPA CSP", w.path)
		}
		c.check(h.Get("Server") == "" && h.Get("Strict-Transport-Security") != "",
			"GET %s: no Server header, HSTS present", w.path)
		if resp.TLS != nil {
			c.check(resp.TLS.Version >= tls.VersionTLS12, "GET %s: TLS %s", w.path, tls.VersionName(resp.TLS.Version))
		}
	}
	return client, base
}

// probeForwardedFor is a documentation address (RFC 5737) sent as a forged
// X-Forwarded-For. pentmax must never report it as the client address.
const probeForwardedFor = "203.0.113.7"

// checkClientIP verifies the trusted-proxy setup end to end: pentmax trusts
// exactly Caddy's network, Caddy discards a client-supplied X-Forwarded-For,
// and pentmax logs the address Caddy saw instead of Caddy's own address.
func (c *checker) checkClientIP(ctx context.Context, client *http.Client, base, pentmaxName string, infos map[string]inspectInfo) {
	caddy, pentmax := infos["caddy"], infos["pentmax"]

	// The frontend network is the only one caddy and pentmax share.
	var shared []string
	for n := range pentmax.NetworkSettings.Networks {
		if _, ok := caddy.NetworkSettings.Networks[n]; ok {
			shared = append(shared, n)
		}
	}
	if len(shared) != 1 {
		c.fail("caddy and pentmax share exactly one network (%v)", shared)
		return
	}
	netName := shared[0]
	subnets, err := c.subnets(ctx, netName)
	if err != nil || len(subnets) == 0 {
		c.fail("network %s: subnet unknown: %v", netName, err)
		return
	}
	caddyIP, err := netip.ParseAddr(caddy.NetworkSettings.Networks[netName].IPAddress)
	if err != nil {
		c.fail("caddy's address on %s: %v", netName, err)
		return
	}

	raw := envValue(pentmax.Config.Env, "PENTMAX_SERVER_TRUSTED_PROXIES")
	trusted, err := config.ParseTrustedProxies(raw)
	if err != nil {
		c.fail("pentmax: invalid PENTMAX_SERVER_TRUSTED_PROXIES %q: %v", raw, err)
		return
	}
	c.check(slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(caddyIP) }),
		"pentmax trusts caddy's address %s (trusted: %q)", caddyIP, raw)
	c.check(len(trusted) > 0 && allWithin(trusted, subnets),
		"trusted proxies %q lie within network %s %v", raw, netName, subnets)

	// A request through Caddy with a forged header, identified by the
	// request ID pentmax returns. The portal path is reachable from any
	// address (PENTMAX_INTERNAL_ALLOW does not apply).
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/portal/composecheck-client-ip", http.NoBody)
	req.Header.Set("X-Forwarded-For", probeForwardedFor)
	resp, err := client.Do(req)
	if err != nil {
		c.fail("probe request: %v", err)
		return
	}
	_ = resp.Body.Close()
	rid := resp.Header.Get("X-Request-ID")
	if rid == "" {
		c.fail("probe response has no X-Request-ID")
		return
	}
	entry, err := c.findAccessLog(ctx, pentmaxName, rid)
	if err != nil {
		c.fail("pentmax access log for request %s: %v", rid, err)
		return
	}

	peer, err := netip.ParseAddrPort(entry.RemoteAddr)
	c.check(err == nil && peer.Addr().Unmap() == caddyIP,
		"request reached pentmax from caddy (remote_addr %s)", entry.RemoteAddr)
	ip, err := netip.ParseAddr(entry.ClientIP)
	if err != nil {
		c.fail("pentmax logged no valid client address (%q)", entry.ClientIP)
		return
	}
	ip = ip.Unmap()
	c.check(ip.String() != probeForwardedFor, "forged X-Forwarded-For is ignored (client_ip %s)", ip)
	c.check(!slices.ContainsFunc(subnets, func(p netip.Prefix) bool { return p.Contains(ip) }),
		"pentmax sees the client, not caddy (client_ip %s outside %v)", ip, subnets)
}

// accessLogEntry is the part of a pentmax access log record we check.
type accessLogEntry struct {
	Msg        string `json:"msg"`
	RequestID  string `json:"request_id"`
	ClientIP   string `json:"client_ip"`
	RemoteAddr string `json:"remote_addr"`
}

// findAccessLog returns pentmax's access log record of request rid. The
// record is written after the response, so it is polled for briefly.
func (c *checker) findAccessLog(ctx context.Context, container, rid string) (accessLogEntry, error) {
	for range 20 {
		out, err := c.docker(ctx, "logs", "--since", "5m", container)
		if err != nil {
			return accessLogEntry{}, err
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			var e accessLogEntry
			if json.Unmarshal([]byte(line), &e) == nil && e.Msg == "http request" && e.RequestID == rid {
				return e, nil
			}
		}
		select {
		case <-ctx.Done():
			return accessLogEntry{}, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return accessLogEntry{}, errors.New("not found")
}

// subnets returns the IPAM subnets of a Docker network.
func (c *checker) subnets(ctx context.Context, network string) ([]netip.Prefix, error) {
	raw, err := c.docker(ctx, "network", "inspect", network)
	if err != nil {
		return nil, err
	}
	var list []networkInfo
	if err := json.Unmarshal(raw, &list); err != nil || len(list) != 1 {
		return nil, fmt.Errorf("cannot parse inspect output of %s", network)
	}
	var out []netip.Prefix
	for _, cfg := range list[0].IPAM.Config {
		p, err := netip.ParsePrefix(cfg.Subnet)
		if err != nil {
			return nil, fmt.Errorf("network %s: %w", network, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// allWithin reports whether every prefix in inner lies inside one of outer:
// pentmax must not trust more than Caddy's network.
func allWithin(inner, outer []netip.Prefix) bool {
	for _, in := range inner {
		if !slices.ContainsFunc(outer, func(o netip.Prefix) bool {
			return o.Bits() <= in.Bits() && o.Contains(in.Masked().Addr())
		}) {
			return false
		}
	}
	return true
}

// envValue returns the value of key in a container's environment.
// openToAll reports whether a PENTMAX_INTERNAL_ALLOW value (Caddy's
// remote_ip ranges, separated by spaces) admits every address: a /0 range,
// or no value at all, for which Caddy's default applies.
func openToAll(raw string) bool {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return true
	}
	for _, f := range fields {
		if p, err := netip.ParsePrefix(f); err == nil && p.Bits() == 0 {
			return true
		}
	}
	return false
}

func envValue(env []string, key string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

func (c *checker) docker(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // G204: fixed program; arguments built by this tool
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return v
	}
	return def
}
