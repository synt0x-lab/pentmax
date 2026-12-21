package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalclient"
	"github.com/synt0x-lab/pentmax/internal/buildinfo"
)

// Environment variables. The names hold no secret.
//
//nolint:gosec // G101: names of variables, not credentials.
const (
	envURL       = "PENTMAX_URL"
	envToken     = "PENTMAX_TOKEN"
	envTokenFile = "PENTMAX_TOKEN_FILE"
	envCAFile    = "PENTMAX_CA_FILE"
)

const (
	tokenPrefix = "pmx_"
	// tokenLength is the prefix and 43 base64url characters.
	tokenLength = len(tokenPrefix) + 43
	// maxTokenFile bounds what is read from a token file.
	maxTokenFile = 4 << 10
)

// settings is the resolved configuration of one invocation.
type settings struct {
	baseURL string // without a trailing slash
	token   string
	caFile  string
}

// parseBaseURL accepts the origin of a pentmax installation: https, or
// plain http for a loopback host only (a local development server). The
// token must never cross a network in clear text.
func parseBaseURL(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("no server: set %s (e.g. https://pentmax.example.com) or use -url", envURL)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", fmt.Errorf("%s: not an absolute URL", raw)
	}
	switch {
	case u.User != nil:
		return "", errors.New("the URL must not contain credentials")
	case u.RawQuery != "" || u.Fragment != "":
		return "", errors.New("the URL must not have a query or fragment")
	case u.Path != "" && u.Path != "/":
		return "", errors.New("the URL must be the origin of pentmax, without a path")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return "", errors.New("plain http is accepted for localhost only; use https")
		}
	default:
		return "", fmt.Errorf("unsupported scheme %q; use https", u.Scheme)
	}
	return u.Scheme + "://" + u.Host, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// loadToken reads the token from the environment or a file and checks its
// form, so that a typo fails here and not as a 401.
func loadToken(getenv func(string) string, tokenFile string, warn func(string)) (string, error) {
	token := getenv(envToken)
	if tokenFile == "" {
		tokenFile = getenv(envTokenFile)
	}
	if tokenFile != "" {
		if token != "" {
			return "", fmt.Errorf("set either %s or a token file, not both", envToken)
		}
		info, err := os.Stat(tokenFile)
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > maxTokenFile {
			return "", errors.New("token file: not a small regular file")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			warn(fmt.Sprintf("warning: %s can be read by other users (chmod 600 it)", tokenFile))
		}
		b, err := os.ReadFile(tokenFile) //nolint:gosec // G304: the user names their own token file.
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	if token == "" {
		return "", fmt.Errorf("no API token: set %s or %s (create a token on your Security page)", envToken, envTokenFile)
	}
	if !validTokenForm(token) {
		return "", errors.New("the API token is malformed: it starts with pmx_ and has 47 characters")
	}
	return token, nil
}

func validTokenForm(token string) bool {
	if len(token) != tokenLength || !strings.HasPrefix(token, tokenPrefix) {
		return false
	}
	for _, r := range token[len(tokenPrefix):] {
		if !isBase64URL(r) {
			return false
		}
	}
	return true
}

func isBase64URL(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_'
}

// newClient returns the generated API client for s: TLS 1.2 or later with
// the system roots or the given CA file, no redirects (a redirect could
// send the request elsewhere), the token on every request.
func newClient(s settings) (*internalclient.ClientWithResponses, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.caFile != "" {
		pem, err := os.ReadFile(s.caFile)
		if err != nil {
			return nil, fmt.Errorf("CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file: no PEM certificate found")
		}
		tlsConfig.RootCAs = pool
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	transport.Proxy = http.ProxyFromEnvironment
	transport.ResponseHeaderTimeout = requestTimeout
	// Each command sets its deadline through its context (uploads take
	// longer than the other requests).
	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	userAgent := "pentmax-cli/" + buildinfo.Get().Version
	return internalclient.NewClientWithResponses(s.baseURL+"/api/internal",
		internalclient.WithHTTPClient(httpClient),
		internalclient.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer "+s.token)
			req.Header.Set("User-Agent", userAgent)
			return nil
		}),
	)
}

// requestTimeout bounds every request but uploads.
const requestTimeout = time.Minute
