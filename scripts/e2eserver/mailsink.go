//go:build integration

package main

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// startMailSink starts a minimal SMTP server on the loopback that accepts
// and discards every message, so that pentmax runs with outbound mail
// configured and its mail routes (the password reset) do their
// real work under the ZAP scans. Plain text on the
// loopback only: the TLS paths are checked against a real server by
// scripts/mailcheck. It returns the port and a stop function that logs the
// number of messages received.
func startMailSink(ctx context.Context) (int, func(), error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, fmt.Errorf("mail sink: %w", err)
	}
	var received atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if serveSMTP(conn) {
					received.Add(1)
				}
			}()
		}
	}()
	stop := func() {
		_ = ln.Close()
		slog.Info("mail sink stopped", slog.Int64("messages", received.Load()))
	}
	return ln.Addr().(*net.TCPAddr).Port, stop, nil
}

// serveSMTP speaks just enough SMTP for one message per connection and
// reports whether a message was accepted.
func serveSMTP(conn net.Conn) bool {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(time.Minute))
	r := bufio.NewReader(conn)
	reply := func(s string) bool {
		_, err := conn.Write([]byte(s + "\r\n"))
		return err == nil
	}
	if !reply("220 e2e mail sink") {
		return false
	}
	accepted := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return accepted
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			reply("250 e2e")
		case strings.HasPrefix(cmd, "MAIL FROM"), strings.HasPrefix(cmd, "RCPT TO"), cmd == "RSET", cmd == "NOOP":
			reply("250 OK")
		case cmd == "DATA":
			reply("354 go ahead")
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return accepted
				}
				if l == ".\r\n" || l == ".\n" {
					break
				}
			}
			accepted = true
			reply("250 OK")
		case cmd == "QUIT":
			reply("221 bye")
			return accepted
		default:
			reply("502 not implemented")
		}
	}
}
