package smtpforward

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// echoServer greets like an SMTP server and echoes lines.
func echoServer(t *testing.T) (net.Listener, *atomic.Int32) {
	t.Helper()
	ln := listen(t)
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.WriteString(c, "220 upstream\r\n")
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					_, _ = io.WriteString(c, "echo "+sc.Text()+"\r\n")
				}
			}()
		}
	}()
	return ln, &n
}

func start(t *testing.T, o Options) net.Listener {
	t.Helper()
	ln := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, o) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return ln
}

func dial(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c, bufio.NewReader(c)
}

func TestRelaysToTheFixedUpstreamOnly(t *testing.T) {
	up, accepted := echoServer(t)
	// Written by the relay goroutine, read here; the echo orders the two over
	// the network, which the race detector does not see as synchronization.
	var (
		mu     sync.Mutex
		dialed []string
	)
	fwd := start(t, Options{
		Upstream: up.Addr().String(),
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, address)
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	})
	c, r := dial(t, fwd.Addr().String())
	if line, _ := r.ReadString('\n'); line != "220 upstream\r\n" {
		t.Fatalf("greeting %q", line)
	}
	// Whatever the client sends is data for the upstream, never a
	// destination: there is no protocol to choose one.
	_, _ = io.WriteString(c, "CONNECT evil.example:25\r\n")
	if line, _ := r.ReadString('\n'); line != "echo CONNECT evil.example:25\r\n" {
		t.Fatalf("relay %q", line)
	}
	mu.Lock()
	defer mu.Unlock()
	if accepted.Load() != 1 || len(dialed) != 1 || dialed[0] != up.Addr().String() {
		t.Fatalf("dialed %v", dialed)
	}
}

func TestLimitsConcurrentConnections(t *testing.T) {
	up, _ := echoServer(t)
	fwd := start(t, Options{Upstream: up.Addr().String(), MaxConns: 1})
	_, r1 := dial(t, fwd.Addr().String())
	if line, _ := r1.ReadString('\n'); !strings.HasPrefix(line, "220") {
		t.Fatalf("first: %q", line)
	}
	_, r2 := dial(t, fwd.Addr().String())
	if _, err := r2.ReadString('\n'); err == nil {
		t.Fatal("second connection relayed beyond the limit")
	}
}

func TestEndsConnectionsAfterMaxDuration(t *testing.T) {
	up, _ := echoServer(t)
	fwd := start(t, Options{Upstream: up.Addr().String(), MaxDuration: 300 * time.Millisecond})
	_, r := dial(t, fwd.Addr().String())
	_, _ = r.ReadString('\n')
	start := time.Now()
	if _, err := r.ReadString('\n'); err == nil {
		t.Fatal("connection still open")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("not ended by the duration limit")
	}
}

func TestUnreachableUpstreamClosesTheClient(t *testing.T) {
	gone := listen(t)
	addr := gone.Addr().String()
	_ = gone.Close()
	fwd := start(t, Options{Upstream: addr, DialTimeout: time.Second})
	_, r := dial(t, fwd.Addr().String())
	if _, err := r.ReadString('\n'); err == nil {
		t.Fatal("client not closed")
	}
}
