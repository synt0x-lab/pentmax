// Package smtpforward is the SMTP forwarder of the Compose stack:
// a TCP relay from the internal mail network to one fixed submission server.
//
// pentmax itself has no route to the internet, so that a server-side
// request forgery reaches nothing outside the stack. The
// forwarder is the only container with egress for mail, and it can reach
// one host and port only, fixed in its own configuration: whoever connects
// cannot choose a destination. It does not speak SMTP and does not
// terminate TLS. pentmax runs STARTTLS or TLS through it and verifies the
// server's certificate for the real host name, so the forwarder sees
// ciphertext only, apart from the greeting and EHLO.
package smtpforward

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Defaults of Options.
const (
	DefaultMaxConns    = 8
	DefaultDialTimeout = 10 * time.Second
	// DefaultMaxDuration bounds one relayed connection: pentmax's
	// mail.timeout is at most 5 minutes.
	DefaultMaxDuration = 6 * time.Minute
)

// Options configure Serve.
type Options struct {
	// Upstream is host:port of the submission server, the only destination.
	Upstream string
	// MaxConns bounds concurrent connections; more are closed at once.
	MaxConns    int
	DialTimeout time.Duration
	MaxDuration time.Duration
	Log         *slog.Logger
	// Dial defaults to net.Dialer.DialContext (tests).
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// Serve relays every connection accepted on ln to o.Upstream until ctx ends,
// then waits for the open connections.
func Serve(ctx context.Context, ln net.Listener, o Options) error {
	if o.Upstream == "" {
		return errors.New("smtpforward: no upstream")
	}
	if o.MaxConns < 1 {
		o.MaxConns = DefaultMaxConns
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = DefaultDialTimeout
	}
	if o.MaxDuration <= 0 {
		o.MaxDuration = DefaultMaxDuration
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Dial == nil {
		o.Dial = (&net.Dialer{}).DialContext
	}
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	slots := make(chan struct{}, o.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			o.Log.WarnContext(ctx, "smtp forwarder busy, connection refused", slog.Int("max_conns", o.MaxConns))
			_ = c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			relay(ctx, c, o)
		})
	}
}

// relay copies between client and upstream in both directions until both
// sides are done or MaxDuration has passed.
func relay(ctx context.Context, client net.Conn, o Options) {
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithTimeout(ctx, o.MaxDuration)
	defer cancel()
	dialCtx, cancelDial := context.WithTimeout(ctx, o.DialTimeout)
	upstream, err := o.Dial(dialCtx, "tcp", o.Upstream)
	cancelDial()
	if err != nil {
		o.Log.WarnContext(ctx, "smtp forwarder cannot reach the mail server",
			slog.String("upstream", o.Upstream), slog.String("error", err.Error()))
		return
	}
	defer func() { _ = upstream.Close() }()
	deadline, _ := ctx.Deadline()
	_ = client.SetDeadline(deadline)
	_ = upstream.SetDeadline(deadline)
	// Shutdown and the duration limit end both copies.
	stopAfter := context.AfterFunc(ctx, func() {
		_ = client.SetDeadline(time.Unix(1, 0))
		_ = upstream.SetDeadline(time.Unix(1, 0))
	})
	defer stopAfter()

	var wg sync.WaitGroup
	wg.Go(func() { pipe(upstream, client) })
	wg.Go(func() { pipe(client, upstream) })
	wg.Wait()
}

// pipe copies src to dst, then half-closes dst so that the other side sees
// the end of the stream.
func pipe(dst, src net.Conn) {
	_, _ = io.Copy(dst, src)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
}
