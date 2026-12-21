package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCheckLoopback(t *testing.T) {
	t.Parallel()
	for addr, ok := range map[string]bool{
		"":               true,
		"127.0.0.1:2526": true,
		"[::1]:2526":     true,
		":2526":          false,
		"0.0.0.0:2526":   false,
		"10.0.0.5:2526":  false,
		"localhost:2526": false,
		"2526":           false,
	} {
		if err := checkLoopback(addr); (err == nil) != ok {
			t.Errorf("checkLoopback(%q) = %v, want ok %v", addr, err, ok)
		}
	}
}

// TestSMTPForwardReadiness: the forwarder answers the readiness probe that
// the Compose health check runs, idling (no mail.smtp_host) and relaying
// (the relay port open; the probe opens no upstream connection), and it
// refuses a readiness address on other interfaces.
func TestSMTPForwardReadiness(t *testing.T) {
	t.Parallel()

	for name, environ := range map[string][]string{
		"idle":     nil,
		"relaying": {"PENTMAX_MAIL_SMTP_HOST=smtp.example.test", "PENTMAX_MAIL_SMTP_PORT=587"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			_ = ln.Close()

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan int, 1)
			go func() {
				code, _, _ := runCmd(t, ctx, environ, "smtp-forward", "-listen", "127.0.0.1:0", "-health-listen", addr)
				done <- code
			}()

			url := "http://" + addr + "/readyz"
			var code int
			var stderr string
			for range 100 {
				if code, _, stderr = runCmd(t, t.Context(), nil, "healthcheck", "-url", url); code == exitOK {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if code != exitOK {
				t.Errorf("healthcheck = %d: %s", code, stderr)
			}
			cancel()
			if got := <-done; got != exitOK {
				t.Errorf("smtp-forward exit code = %d, want %d", got, exitOK)
			}
		})
	}

	code, _, stderr := runCmd(t, t.Context(), nil, "smtp-forward", "-health-listen", "0.0.0.0:2526")
	if code != exitUsage || !strings.Contains(stderr, "loopback") {
		t.Errorf("non-loopback readiness address = %d: %s", code, stderr)
	}
}
