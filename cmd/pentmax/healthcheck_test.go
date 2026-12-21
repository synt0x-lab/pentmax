package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadinessURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		listen, want string
		wantErr      bool
	}{
		{listen: ":8080", want: "http://127.0.0.1:8080/readyz"},
		{listen: "0.0.0.0:8080", want: "http://127.0.0.1:8080/readyz"},
		{listen: "[::]:9000", want: "http://127.0.0.1:9000/readyz"},
		{listen: "127.0.0.1:18080", want: "http://127.0.0.1:18080/readyz"},
		{listen: "[::1]:8080", want: "http://[::1]:8080/readyz"},
		{listen: "localhost:8080", want: "http://localhost:8080/readyz"},
		{listen: "8080", wantErr: true},
	}
	for _, tt := range tests {
		got, err := readinessURL(tt.listen)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("readinessURL(%q) = %q, %v; want %q, error %v", tt.listen, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestHealthcheck(t *testing.T) {
	t.Parallel()

	status := map[string]int{
		"/readyz": http.StatusOK, "/ok/readyz": http.StatusOK, "/down/readyz": http.StatusServiceUnavailable,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/readyz" {
			http.Redirect(w, r, "/ok/readyz", http.StatusFound)
			return
		}
		code, ok := status[r.URL.Path]
		if !ok {
			code = http.StatusNotFound
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	listen := strings.TrimPrefix(srv.URL, "http://")

	tests := []struct {
		name       string
		args       []string
		environ    []string
		wantCode   int
		wantStderr string
	}{
		{name: "ready", args: []string{"-url", srv.URL + "/ok/readyz"}, wantCode: exitOK},
		{name: "not ready", args: []string{"-url", srv.URL + "/down/readyz"}, wantCode: exitError, wantStderr: "answered 503"},
		{name: "redirect is unhealthy", args: []string{"-url", srv.URL + "/redirect/readyz"}, wantCode: exitError, wantStderr: "answered 302"},
		{name: "derived from listen address", environ: []string{"PENTMAX_SERVER_LISTEN_ADDRESS=" + listen}, wantCode: exitOK},
		{name: "unreachable", args: []string{"-url", "http://127.0.0.1:1/readyz"}, wantCode: exitError, wantStderr: "pentmax healthcheck:"},
		{name: "https rejected", args: []string{"-url", "https://example.org/"}, wantCode: exitUsage, wantStderr: "absolute http://"},
		{name: "relative rejected", args: []string{"-url", "/readyz"}, wantCode: exitUsage, wantStderr: "absolute http://"},
		{name: "unknown variable", environ: []string{"PENTMAX_NOPE=1"}, wantCode: exitConfig, wantStderr: "invalid configuration"},
		{name: "bad listen address", environ: []string{"PENTMAX_SERVER_LISTEN_ADDRESS=8080"}, wantCode: exitConfig, wantStderr: "listen_address"},
		{name: "unexpected argument", args: []string{"now"}, wantCode: exitUsage, wantStderr: "unexpected arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, _, stderr := runCmd(t, t.Context(), tt.environ, append([]string{"healthcheck"}, tt.args...)...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr)
			}
			if !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantStderr)
			}
		})
	}
}
