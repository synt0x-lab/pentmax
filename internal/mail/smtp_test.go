package mail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
)

// testCert returns a certificate for name and a PEM file with it as CA.
func testCert(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, ca
}

// fakeSMTP is a minimal submission server for the tests.
type fakeSMTP struct {
	ln       net.Listener
	tls      *tls.Config
	startTLS bool
	implicit bool
	user     string
	pass     string
	rcptCode int

	mu    sync.Mutex
	cmds  []string
	msgs  []string
	authd bool
	wg    sync.WaitGroup
}

func newFakeSMTP(t *testing.T, cert tls.Certificate, f *fakeSMTP) *fakeSMTP {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	f.tls = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				f.serve(c)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		f.wg.Wait()
	})
	return f
}

func (f *fakeSMTP) record(cmd string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, cmd)
}

func (f *fakeSMTP) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	secure := false
	if f.implicit {
		tc := tls.Server(conn, f.tls)
		if tc.HandshakeContext(context.Background()) != nil {
			return
		}
		conn, secure = tc, true
	}
	tp := textproto.NewConn(conn)
	_ = tp.PrintfLine("220 mail.test ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		f.record(verb)
		switch verb {
		case "EHLO":
			lines := []string{"mail.test"}
			if f.startTLS && !secure {
				lines = append(lines, "STARTTLS")
			}
			if f.user != "" && secure {
				lines = append(lines, "AUTH PLAIN")
			}
			for i, l := range lines {
				sep := "-"
				if i == len(lines)-1 {
					sep = " "
				}
				_ = tp.PrintfLine("250%s%s", sep, l)
			}
		case "STARTTLS":
			_ = tp.PrintfLine("220 go ahead")
			tc := tls.Server(conn, f.tls)
			if tc.HandshakeContext(context.Background()) != nil {
				return
			}
			conn, secure = tc, true
			tp = textproto.NewConn(conn)
		case "AUTH":
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(arg, "PLAIN "))
			if string(raw) == "\x00"+f.user+"\x00"+f.pass {
				f.mu.Lock()
				f.authd = true
				f.mu.Unlock()
				_ = tp.PrintfLine("235 ok")
			} else {
				_ = tp.PrintfLine("535 no")
			}
		case "MAIL":
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			if f.rcptCode != 0 {
				_ = tp.PrintfLine("%d <%s> not now", f.rcptCode, strings.TrimSuffix(strings.TrimPrefix(arg, "TO:<"), ">"))
			} else {
				_ = tp.PrintfLine("250 ok")
			}
		case "DATA":
			_ = tp.PrintfLine("354 go")
			data, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.msgs = append(f.msgs, string(data))
			f.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 unknown")
		}
	}
}

func (f *fakeSMTP) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

func (f *fakeSMTP) messages() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.msgs...)
}

func mailConfig(f *fakeSMTP, ca, mode string) config.Mail {
	return config.Mail{
		SMTPHost: "mail.test", SMTPPort: 587, TLS: mode, ConnectAddress: f.ln.Addr().String(),
		From: "Pentmax <pentmax@example.com>", CAFile: ca, Timeout: 5 * time.Second,
	}
}

func testMessage(t *testing.T) []byte {
	t.Helper()
	from, _ := config.ParseMailFrom("Pentmax <pentmax@example.com>")
	raw, err := build(from, Message{To: "ada@example.com", Subject: "Hello", Body: "Line one\nhttps://pentmax.example.com/x#tok"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func send(t *testing.T, c config.Mail) error {
	t.Helper()
	s, err := NewSMTP(c)
	if err != nil {
		t.Fatal(err)
	}
	return s.Send(context.Background(), "ada@example.com", testMessage(t))
}

func TestSMTPStartTLSWithAuth(t *testing.T) {
	cert, ca := testCert(t, "mail.test")
	f := newFakeSMTP(t, cert, &fakeSMTP{startTLS: true, user: "pentmax", pass: "s3cret pass"})
	c := mailConfig(f, ca, config.MailTLSStartTLS)
	c.Username, c.Password = "pentmax", config.NewSecret("s3cret pass")
	if err := send(t, c); err != nil {
		t.Fatalf("send: %v", err)
	}
	msgs := f.messages()
	if len(msgs) != 1 || !strings.Contains(msgs[0], "https://pentmax.example.com/x#tok") {
		t.Fatalf("messages = %q", msgs)
	}
	f.mu.Lock()
	authd := f.authd
	f.mu.Unlock()
	if !authd {
		t.Fatal("not authenticated")
	}
	// AUTH only after STARTTLS.
	cmds := strings.Join(f.commands(), " ")
	if !strings.HasPrefix(cmds, "EHLO STARTTLS EHLO AUTH MAIL RCPT DATA") {
		t.Fatalf("commands = %s", cmds)
	}
}

// The central guarantee of mail.tls starttls: a server (or a man in the
// middle stripping the capability) without STARTTLS gets nothing, not the
// password and not the message.
func TestSMTPRefusesServerWithoutSTARTTLS(t *testing.T) {
	cert, ca := testCert(t, "mail.test")
	f := newFakeSMTP(t, cert, &fakeSMTP{startTLS: false, user: "pentmax", pass: "x"})
	c := mailConfig(f, ca, config.MailTLSStartTLS)
	c.Username, c.Password = "pentmax", config.NewSecret("x")
	err := send(t, c)
	if !errors.Is(err, ErrNoSTARTTLS) || !IsPermanent(err) || errorCode(err) != CodeNoSTARTTLS {
		t.Fatalf("err = %v", err)
	}
	for _, cmd := range f.commands() {
		if cmd == "AUTH" || cmd == "MAIL" || cmd == "DATA" {
			t.Fatalf("sent %s without TLS: %v", cmd, f.commands())
		}
	}
}

func TestSMTPRefusesCertificateForAnotherName(t *testing.T) {
	cert, ca := testCert(t, "other.test")
	f := newFakeSMTP(t, cert, &fakeSMTP{startTLS: true})
	err := send(t, mailConfig(f, ca, config.MailTLSStartTLS))
	if err == nil || !IsPermanent(err) || errorCode(err) != CodeTLS {
		t.Fatalf("err = %v (code %s)", err, errorCode(err))
	}
	if len(f.messages()) != 0 {
		t.Fatal("message delivered over an unverified connection")
	}
}

func TestSMTPRefusesUnknownAuthority(t *testing.T) {
	cert, _ := testCert(t, "mail.test")
	_, otherCA := testCert(t, "mail.test")
	f := newFakeSMTP(t, cert, &fakeSMTP{startTLS: true})
	err := send(t, mailConfig(f, otherCA, config.MailTLSStartTLS))
	if err == nil || !IsPermanent(err) {
		t.Fatalf("err = %v", err)
	}
}

func TestSMTPImplicitTLS(t *testing.T) {
	cert, ca := testCert(t, "mail.test")
	f := newFakeSMTP(t, cert, &fakeSMTP{implicit: true})
	if err := send(t, mailConfig(f, ca, config.MailTLSImplicit)); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(f.messages()) != 1 {
		t.Fatal("not delivered")
	}
}

func TestSMTPClearTextOnlyWhenConfigured(t *testing.T) {
	cert, _ := testCert(t, "mail.test")
	f := newFakeSMTP(t, cert, &fakeSMTP{})
	if err := send(t, mailConfig(f, "", config.MailTLSNone)); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(f.messages()) != 1 {
		t.Fatal("not delivered")
	}
}

func TestSMTPReplyCodes(t *testing.T) {
	for _, tc := range []struct {
		code      int
		permanent bool
	}{{550, true}, {451, false}} {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			cert, ca := testCert(t, "mail.test")
			f := newFakeSMTP(t, cert, &fakeSMTP{startTLS: true, rcptCode: tc.code})
			err := send(t, mailConfig(f, ca, config.MailTLSStartTLS))
			if err == nil || IsPermanent(err) != tc.permanent {
				t.Fatalf("err = %v, permanent = %v", err, IsPermanent(err))
			}
			// Servers repeat the address in their reply; errors reach the log.
			if strings.Contains(err.Error(), "@") {
				t.Fatalf("the server's reply text is in the error: %v", err)
			}
		})
	}
}

func TestSMTPUnreachableIsTransient(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	c := config.Mail{
		SMTPHost: "mail.test", SMTPPort: 587, TLS: config.MailTLSStartTLS, ConnectAddress: addr,
		From: "pentmax@example.com", Timeout: 2 * time.Second,
	}
	err = send(t, c)
	if err == nil || IsPermanent(err) || errorCode(err) != CodeUnavailable {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildRefusesHeaderInjection(t *testing.T) {
	from, _ := config.ParseMailFrom("Pentmax <pentmax@example.com>")
	for _, m := range []Message{
		{To: "ada@example.com\r\nBcc: eve@example.com", Subject: "s", Body: "b"},
		{To: "Ada <ada@example.com>", Subject: "s", Body: "b"},
		{To: "ada@example.com, eve@example.com", Subject: "s", Body: "b"},
		{To: "ada@example.com", Subject: "s\r\nBcc: eve@example.com", Body: "b"},
		{To: "ada@example.com", Subject: "", Body: "b"},
	} {
		if _, err := build(from, m, time.Now()); err == nil {
			t.Errorf("built %+v", m)
		}
	}
}

func TestBuildHeadersAndBody(t *testing.T) {
	from, _ := config.ParseMailFrom("Pentmax <pentmax@example.com>")
	long := strings.Repeat("x", 120)
	raw, err := build(from, Message{To: "ada@example.com", Subject: "Jelszó", Body: "a=b\n" + long + "\n\r\nBcc: eve@example.com"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	head, body, ok := strings.Cut(string(raw), "\r\n\r\n")
	if !ok {
		t.Fatal("no header end")
	}
	for _, want := range []string{
		`From: "Pentmax" <pentmax@example.com>`, "To: <ada@example.com>", "Subject: =?utf-8?q?Jelsz=C3=B3?=",
		"Auto-Submitted: auto-generated", "Content-Transfer-Encoding: quoted-printable", "Message-ID: <",
	} {
		if !strings.Contains(head, want) {
			t.Errorf("header lacks %q:\n%s", want, head)
		}
	}
	if strings.Count(head, "Bcc") != 0 {
		t.Fatal("body leaked into the header")
	}
	// Quoted-printable: "=" encoded, long lines soft-broken.
	if !strings.Contains(body, "a=3Db") {
		t.Errorf("body not quoted-printable: %q", body)
	}
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		if len(sc.Text()) > 76 {
			t.Errorf("line longer than 76: %q", sc.Text())
		}
	}
}

func TestSealer(t *testing.T) {
	a, _ := newSealer()
	b, _ := newSealer()
	sealed, err := a.seal("d1", sealedLink{To: "ada@example.com", Link: "https://x/#t"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "ada") {
		t.Fatal("not sealed")
	}
	var l sealedLink
	if err := a.open("d1", sealed, &l); err != nil || l.To != "ada@example.com" {
		t.Fatalf("open: %v %+v", err, l)
	}
	if err := a.open("d2", sealed, &l); !errors.Is(err, ErrSealedElsewhere) {
		t.Fatalf("other domain: %v", err)
	}
	if err := b.open("d1", sealed, &l); !errors.Is(err, ErrSealedElsewhere) {
		t.Fatalf("other process: %v", err)
	}
	if err := a.open("d1", "!!", &l); !errors.Is(err, ErrSealedElsewhere) {
		t.Fatalf("garbage: %v", err)
	}
}
