// Command mailcheck verifies outbound mail end to end on a running `prod`
// Compose stack: pentmax -> smtp-forward -> a Mailpit SMTP
// server on the mail egress network, with a test CA of its own.
//
//	go run ./scripts/mailcheck [-compose deploy/compose.yaml] [-https-port 443]
//
// Scenarios, each with a fresh account and a password reset requested
// through Caddy (the reset mail is the one mail anybody can trigger):
//
//	starttls    STARTTLS required by the server, AUTH PLAIN  -> delivered
//	implicit    TLS from the first byte (port 465 style), AUTH -> delivered
//	no-starttls server offers no STARTTLS                    -> refused, smtp_no_starttls
//	wrong-host  certificate not valid for mail.smtp_host     -> refused, smtp_tls
//
// A delivered message must carry the reset link and none of the account's
// details beyond its address. Afterwards the stack is brought
// back to its own configuration and Mailpit is removed. The accounts made
// for the check stay (deactivate them, or run it on a disposable stack).
//
// The generated files (CA, certificate, key, password file, Compose
// override) live in bin/mailcheck and are test material only.
package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// mailpitImage is Mailpit 1.33.1 (MIT), pinned by digest.
const mailpitImage = "axllent/mailpit:v1.33.1@sha256:aef2aacc11f075ec0fb6874275ee4a421e688e11a96ebb296134d1735c7761ce"

const (
	// smtpHost is the name the certificate is issued for; otherHost is a
	// second alias of the same server that the certificate does not cover.
	smtpHost  = "smtp.mailcheck.test"
	otherHost = "other.mailcheck.test"
	smtpPort  = "1025"
	smtpUser  = "pentmax"
	apiPort   = "18025"
)

type scenario struct {
	name    string
	host    string // mail.smtp_host
	tlsMode string // mail.tls
	server  string // starttls | tls | plain
	auth    bool
	// wantCode is the job error code of a refused delivery; empty means the
	// message must arrive.
	wantCode string
}

var scenarios = []scenario{
	{name: "starttls", host: smtpHost, tlsMode: "starttls", server: "starttls", auth: true},
	{name: "implicit", host: smtpHost, tlsMode: "tls", server: "tls", auth: true},
	{name: "no-starttls", host: smtpHost, tlsMode: "starttls", server: "plain", wantCode: "smtp_no_starttls"},
	{name: "wrong-host", host: otherHost, tlsMode: "starttls", server: "starttls", wantCode: "smtp_tls"},
}

type checker struct {
	compose string
	dir     string // absolute bin/mailcheck
	failed  int
}

func (c *checker) ok(format string, args ...any) { fmt.Printf("  ok    "+format+"\n", args...) }
func (c *checker) fail(format string, args ...any) {
	c.failed++
	fmt.Printf("  FAIL  "+format+"\n", args...)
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
	only := flag.String("only", "", "run only this scenario")
	flag.Parse()
	os.Exit(run(*composeFile, *httpsPort, *only))
}

func run(composeFile string, httpsPort int, only string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	compose, err := filepath.Abs(composeFile)
	if err != nil {
		return die(err)
	}
	dir, err := filepath.Abs(filepath.Join("bin", "mailcheck"))
	if err != nil {
		return die(err)
	}
	c := &checker{compose: compose, dir: dir}
	password, err := c.prepare()
	if err != nil {
		return die(err)
	}
	client, base, err := c.httpsClient(ctx, httpsPort)
	if err != nil {
		return die(err)
	}
	stamp := time.Now().UTC().Format("20060102150405")
	for _, s := range scenarios {
		if only != "" && s.name != only {
			continue
		}
		fmt.Printf("\nscenario %s (server %s, mail.tls %s, host %s)\n", s.name, s.server, s.tlsMode, s.host)
		if err := c.scenario(ctx, s, client, base, password, stamp); err != nil {
			c.fail("%s: %v", s.name, err)
		}
	}
	// Part of the result: a stack left on the test server is a failure.
	c.restore()
	if c.failed > 0 {
		fmt.Printf("\n%d check(s) failed\n", c.failed)
		return 1
	}
	fmt.Println("\nall mail checks passed")
	return 0
}

func die(err error) int {
	_, _ = fmt.Fprintln(os.Stderr, "mailcheck:", err)
	return 1
}

// prepare writes the test CA, the server certificate for smtpHost, the
// Mailpit password file and pentmax's password file. It returns the SMTP
// password.
func (c *checker) prepare() (string, error) {
	if err := os.MkdirAll(c.dir, 0o755); err != nil { //nolint:gosec // G301: the containers (uid 65532) read the files
		return "", err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pentmax mailcheck test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: smtpHost},
		DNSNames:     []string{smtpHost},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	password := hex.EncodeToString(secret)
	files := map[string][]byte{
		"ca.pem":        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		"cert.pem":      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		"key.pem":       pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		"auth":          []byte(smtpUser + ":" + password + "\n"),
		"smtp_password": []byte(password),
	}
	for name, b := range files {
		// Readable by the container users: test material for a throwaway CA.
		if err := os.WriteFile(filepath.Join(c.dir, name), b, 0o644); err != nil { //nolint:gosec // G306: see above
			return "", err
		}
	}
	return password, nil
}

// override writes the Compose override of a scenario: Mailpit on the mail
// egress network under both host names, and pentmax trusting the test CA.
func (c *checker) override(s scenario) (string, error) {
	args := []string{`"--smtp", "0.0.0.0:` + smtpPort + `"`, `"--listen", "0.0.0.0:8025"`, `"--disable-version-check"`, `"--smtp-disable-rdns"`}
	switch s.server {
	case "starttls":
		args = append(args, `"--smtp-tls-cert", "/certs/cert.pem"`, `"--smtp-tls-key", "/certs/key.pem"`, `"--smtp-require-starttls"`)
	case "tls":
		args = append(args, `"--smtp-tls-cert", "/certs/cert.pem"`, `"--smtp-tls-key", "/certs/key.pem"`, `"--smtp-require-tls"`)
	}
	if s.server != "plain" {
		// Only over TLS: Mailpit refuses AUTH in clear text by default.
		args = append(args, `"--smtp-auth-file", "/certs/auth"`)
	}
	pentmaxEnv := fmt.Sprintf(`      PENTMAX_MAIL_TLS: %s
      PENTMAX_MAIL_FROM: "Pentmax <pentmax@mailcheck.test>"
      PENTMAX_MAIL_CA_FILE: /run/mailcheck/ca.pem
`, s.tlsMode)
	if s.auth {
		pentmaxEnv += `      PENTMAX_MAIL_USERNAME: ` + smtpUser + `
      PENTMAX_MAIL_PASSWORD_FILE: /run/mailcheck/smtp_password
`
	}
	dir := filepath.ToSlash(c.dir)
	y := `# Generated by scripts/mailcheck. Test material only.
services:
  mailpit:
    profiles: [mailcheck]
    image: ` + mailpitImage + `
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    command: [` + strings.Join(args, ", ") + `]
    networks:
      mail-egress:
        aliases: [` + smtpHost + `, ` + otherHost + `]
    ports:
      - "127.0.0.1:` + apiPort + `:8025"
    volumes:
      - "` + dir + `:/certs:ro"
    tmpfs:
      - /tmp:size=16m,mode=1777
  pentmax:
    environment:
` + pentmaxEnv + `    volumes:
      - "` + dir + `:/run/mailcheck:ro"
`
	path := filepath.Join(c.dir, "compose.override.yaml")
	return path, os.WriteFile(path, []byte(y), 0o644) //nolint:gosec // G306: not secret
}

func (c *checker) scenario(ctx context.Context, s scenario, client *http.Client, base, password, stamp string) error {
	path, err := c.override(s)
	if err != nil {
		return err
	}
	env := []string{"PENTMAX_MAIL_SMTP_HOST=" + s.host, "PENTMAX_MAIL_SMTP_PORT=" + smtpPort}
	files := []string{"-f", c.compose, "-f", path}
	// Recreate Mailpit with the scenario's flags and pentmax/smtp-forward with
	// the scenario's settings; --wait returns once pentmax is healthy.
	if _, err := c.composeRun(ctx, env, append(files, "--profile", "prod", "--profile", "mailcheck",
		"up", "-d", "--wait", "--wait-timeout", "180", "--force-recreate", "--no-deps", "mailpit", "smtp-forward", "pentmax")...); err != nil {
		return err
	}
	since := time.Now().UTC().Add(-time.Second).Format(time.RFC3339)

	email := fmt.Sprintf("mailcheck-%s-%s@mailcheck.test", s.name, stamp)
	name := "Mailcheck Canary " + strings.ToUpper(s.name)
	if err := c.createUser(ctx, env, files, email, name); err != nil {
		return err
	}
	c.ok("account created")
	if err := c.requestReset(ctx, client, base, email); err != nil {
		return err
	}
	c.ok("reset requested through caddy (202)")

	if s.wantCode == "" {
		msg, err := waitMessage(ctx, email, 90*time.Second)
		if err != nil {
			return err
		}
		c.ok("message delivered to Mailpit")
		c.check(msg.Subject == "Reset your Pentmax password", "subject %q", msg.Subject)
		c.check(strings.Contains(msg.Text, "/reset-password#"), "body carries the reset link")
		c.check(!strings.Contains(msg.Text, name) && !strings.Contains(msg.Text, password),
			"body names neither the account nor the SMTP password")
		c.check(!strings.Contains(msg.Text, "mailcheck-"+s.name), "body does not repeat the address")
		return nil
	}
	line, err := c.waitLog(ctx, env, files, since, s.wantCode, 90*time.Second)
	if err != nil {
		return err
	}
	c.ok("delivery refused: %s", line)
	c.check(!strings.Contains(line, email), "log line does not contain the address")
	n, err := countMessages(ctx, email)
	if err != nil {
		return err
	}
	c.check(n == 0, "nothing reached Mailpit (%d messages)", n)
	return nil
}

func (c *checker) createUser(ctx context.Context, env, files []string, email, name string) error {
	pw := make([]byte, 18)
	if _, err := rand.Read(pw); err != nil {
		return err
	}
	args := append(append([]string{}, files...), "--profile", "prod", "run", "--rm", "-T", "--no-deps", "pentmax",
		"admin", "create", "-email", email, "-name", name, "-role", "pentester", "-password-stdin")
	cmd := exec.CommandContext(ctx, "docker", append([]string{"compose"}, args...)...) //nolint:gosec // G204: fixed program
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = strings.NewReader(hex.EncodeToString(pw) + "Aa1!\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("admin create: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (c *checker) requestReset(ctx context.Context, client *http.Client, base, email string) error {
	body, _ := json.Marshal(map[string]string{"email": email})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/internal/password-reset", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusAccepted {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("password reset request: %d %s", resp.StatusCode, b)
	}
	return nil
}

// waitLog waits for pentmax's "mail delivery failed" line with code.
func (c *checker) waitLog(ctx context.Context, env, files []string, since, code string, limit time.Duration) (string, error) {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		out, err := c.composeRun(ctx, env, append(append([]string{}, files...), "--profile", "prod", "logs", "--no-color", "--no-log-prefix", "--since", since, "pentmax")...)
		if err != nil {
			return "", err
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			if strings.Contains(line, "mail delivery failed") && strings.Contains(line, `"code":"`+code+`"`) {
				return strings.TrimSpace(line), nil
			}
		}
		time.Sleep(3 * time.Second)
	}
	return "", fmt.Errorf("no %q delivery failure logged within %s", code, limit)
}

type mailpitMessage struct {
	ID      string
	Subject string
	Text    string
}

func waitMessage(ctx context.Context, to string, limit time.Duration) (mailpitMessage, error) {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		ids, err := search(ctx, to)
		if err != nil {
			return mailpitMessage{}, err
		}
		if len(ids) > 0 {
			var m mailpitMessage
			err := getJSON(ctx, "/api/v1/message/"+ids[0], &m)
			return m, err
		}
		time.Sleep(2 * time.Second)
	}
	return mailpitMessage{}, fmt.Errorf("no message for the account within %s", limit)
}

func countMessages(ctx context.Context, to string) (int, error) {
	ids, err := search(ctx, to)
	return len(ids), err
}

func search(ctx context.Context, to string) ([]string, error) {
	var r struct {
		Messages []struct {
			ID string
			To []struct{ Address string }
		}
	}
	if err := getJSON(ctx, "/api/v1/messages?limit=200", &r); err != nil {
		return nil, err
	}
	var ids []string
	for _, m := range r.Messages {
		for _, a := range m.To {
			if strings.EqualFold(a.Address, to) {
				ids = append(ids, m.ID)
			}
		}
	}
	return ids, nil
}

func getJSON(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+apiPort+path, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mailpit %s: %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(v)
}

// restore removes Mailpit and brings pentmax and the forwarder back to the
// stack's own configuration.
func (c *checker) restore() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	fmt.Println("\nrestoring the stack's own mail configuration")
	path := filepath.Join(c.dir, "compose.override.yaml")
	if _, err := c.composeRun(ctx, nil, "-f", c.compose, "-f", path, "--profile", "mailcheck", "rm", "-s", "-f", "mailpit"); err != nil {
		c.fail("removing mailpit: %v", err)
	}
	if _, err := c.composeRun(ctx, nil, "-f", c.compose, "--profile", "prod",
		"up", "-d", "--wait", "--wait-timeout", "180", "--force-recreate", "--no-deps", "smtp-forward", "pentmax"); err != nil {
		c.fail("restoring pentmax: %v", err)
		return
	}
	c.ok("pentmax and smtp-forward recreated with the stack's configuration")
}

func (c *checker) composeRun(ctx context.Context, env []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", append([]string{"compose"}, args...)...) //nolint:gosec // G204: fixed program; arguments built by this tool
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("docker compose %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// httpsClient trusts exactly Caddy's internal CA root, like composecheck.
func (c *checker) httpsClient(ctx context.Context, port int) (*http.Client, string, error) {
	out, err := c.composeRun(ctx, nil, "-f", c.compose, "--profile", "prod", "ps", "-q", "caddy")
	if err != nil {
		return nil, "", err
	}
	caddy := strings.TrimSpace(string(out))
	if caddy == "" {
		return nil, "", errors.New("caddy is not running: start the stack with task compose:up")
	}
	cmd := exec.CommandContext(ctx, "docker", "cp", caddy+":/data/caddy/pki/authorities/local/root.crt", "-") //nolint:gosec // G204: fixed program
	archive, err := cmd.Output()
	if err != nil {
		return nil, "", fmt.Errorf("reading caddy's internal CA root: %w", err)
	}
	tr := tar.NewReader(bytes.NewReader(archive))
	if _, err := tr.Next(); err != nil {
		return nil, "", fmt.Errorf("reading caddy's internal CA root: %w", err)
	}
	pemBytes, err := io.ReadAll(io.LimitReader(tr, 1<<20))
	if err != nil {
		return nil, "", err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, "", errors.New("caddy's internal CA root is not valid PEM")
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, p, _ := net.SplitHostPort(addr)
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", p))
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, "https://localhost:" + strconv.Itoa(port), nil
}

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return v
	}
	return def
}
