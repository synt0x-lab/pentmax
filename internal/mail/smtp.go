package mail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	netmail "net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
)

// Errors a delivery can end with. Each is permanent: another attempt with
// the same configuration cannot succeed.
var (
	// ErrNoSTARTTLS means the server does not offer STARTTLS while
	// mail.tls is starttls. pentmax never falls back to clear text.
	ErrNoSTARTTLS = errors.New("mail: the SMTP server does not offer STARTTLS")
	// ErrNoAuth means credentials are configured but the server offers no
	// AUTH.
	ErrNoAuth = errors.New("mail: the SMTP server offers no authentication")
)

// Sender delivers one rendered message.
type Sender interface {
	Send(ctx context.Context, to string, msg []byte) error
}

// SMTP sends through a submission server.
type SMTP struct {
	host     string
	dial     string
	mode     string
	username string
	password config.Secret
	from     string
	helo     string
	timeout  time.Duration
	tls      *tls.Config
	dialer   func(ctx context.Context, network, address string) (net.Conn, error)
}

// NewSMTP returns an SMTP sender for a validated configuration.
func NewSMTP(c config.Mail) (*SMTP, error) {
	from, err := config.ParseMailFrom(c.From)
	if err != nil {
		return nil, fmt.Errorf("mail.from %w", err)
	}
	s := &SMTP{
		host: c.SMTPHost, dial: net.JoinHostPort(c.SMTPHost, strconv.Itoa(c.SMTPPort)), mode: c.TLS,
		username: c.Username, password: c.Password, from: from.Address, timeout: c.Timeout,
		helo: heloName(from), dialer: (&net.Dialer{}).DialContext,
	}
	if c.ConnectAddress != "" {
		s.dial = c.ConnectAddress
	}
	if c.TLS != config.MailTLSNone {
		s.tls = &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, fmt.Errorf("mail.ca_file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("mail.ca_file: no PEM certificate found")
			}
			s.tls.RootCAs = pool
		}
	}
	return s, nil
}

// heloName is the name pentmax greets with: the sender's domain, which
// many servers expect to resolve, rather than a container's host name.
func heloName(from *netmail.Address) string {
	if i := strings.LastIndex(from.Address, "@"); i >= 0 && i < len(from.Address)-1 {
		return from.Address[i+1:]
	}
	return "localhost"
}

// Send delivers msg to one recipient within the configured timeout.
func (s *SMTP) Send(ctx context.Context, to string, msg []byte) (err error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	conn, err := s.dialer(ctx, "tcp", s.dial)
	if err != nil {
		return fmt.Errorf("mail: connecting to %s: %w", s.dial, err)
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	// The context ends the dialogue too, not only the dial.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if s.mode == config.MailTLSImplicit {
		tc := tls.Client(conn, s.tls)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return classifyTLS(err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, s.host)
	if err != nil {
		_ = conn.Close()
		return classify("greeting", err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Hello(s.helo); err != nil {
		return classify("EHLO", err)
	}
	if s.mode == config.MailTLSStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return ErrNoSTARTTLS
		}
		if err := c.StartTLS(s.tls); err != nil {
			return classifyTLS(err)
		}
	}
	if s.username != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return ErrNoAuth
		}
		// PlainAuth itself refuses a connection without TLS.
		if err := c.Auth(smtp.PlainAuth("", s.username, s.password.Reveal(), s.host)); err != nil {
			return classify("AUTH", err)
		}
	}
	if err := c.Mail(s.from); err != nil {
		return classify("MAIL FROM", err)
	}
	if err := c.Rcpt(to); err != nil {
		return classify("RCPT TO", err)
	}
	w, err := c.Data()
	if err != nil {
		return classify("DATA", err)
	}
	if _, err := w.Write(msg); err != nil {
		return classify("DATA", err)
	}
	if err := w.Close(); err != nil {
		return classify("DATA", err)
	}
	if err := c.Quit(); err != nil {
		// The message was accepted with the reply to DATA.
		return nil
	}
	return nil
}

// permanentError marks a delivery error another attempt cannot fix.
type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// IsPermanent reports whether a delivery error is permanent: a 5xx reply,
// a certificate that does not verify, a server without STARTTLS or AUTH.
func IsPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p) || errors.Is(err, ErrNoSTARTTLS) || errors.Is(err, ErrNoAuth)
}

// classify wraps an SMTP error: 5xx replies are permanent, everything else
// (4xx, network) may succeed later.
func classify(step string, err error) error {
	var te *textproto.Error
	if errors.As(err, &te) {
		r := replyError{step: step, code: te.Code}
		if te.Code >= 500 {
			return permanentError{r}
		}
		return r
	}
	return fmt.Errorf("mail: %s: %w", step, err)
}

// replyError is a refusal by the SMTP server. Its text is dropped: servers
// often repeat the recipient's address in it, and errors reach the log.
type replyError struct {
	step string
	code int
}

func (r replyError) Error() string {
	return fmt.Sprintf("mail: %s refused with SMTP code %d", r.step, r.code)
}

// classifyTLS makes certificate errors permanent: a server whose
// certificate does not verify for mail.smtp_host never receives mail.
func classifyTLS(err error) error {
	var (
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		verify   *tls.CertificateVerificationError
	)
	if errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &verify) {
		return permanentError{tlsError{err}}
	}
	return tlsError{err}
}

// tlsError is a failed TLS handshake.
type tlsError struct{ err error }

func (t tlsError) Error() string { return "mail: TLS: " + t.err.Error() }
func (t tlsError) Unwrap() error { return t.err }
