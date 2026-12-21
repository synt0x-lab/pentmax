// Package mailtest captures the mail pentmax sends, for tests.
package mailtest

import (
	"context"
	"database/sql"
	"io"
	"mime/quotedprintable"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/mail"
)

// Origins of the links in test messages.
const (
	InternalOrigin = "https://pentmax.example.test"
	PortalOrigin   = "https://portal.example.test"
)

// Message is one captured message.
type Message struct {
	To      string
	Subject string
	// Body is the decoded text.
	Body string
	Raw  string
}

// Outbox is a mail.Sender that keeps every message.
type Outbox struct {
	mu   sync.Mutex
	msgs []Message
}

// Send implements mail.Sender.
func (o *Outbox) Send(_ context.Context, to string, msg []byte) error {
	raw := string(msg)
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if err != nil {
		return err
	}
	m := Message{To: to, Raw: raw, Body: strings.ReplaceAll(string(decoded), "\r\n", "\n")}
	for line := range strings.SplitSeq(head, "\r\n") {
		if v, ok := strings.CutPrefix(line, "Subject: "); ok {
			m.Subject = v
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.msgs = append(o.msgs, m)
	return nil
}

// Messages returns the captured messages.
func (o *Outbox) Messages() []Message {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Message(nil), o.msgs...)
}

var linkPattern = regexp.MustCompile(`https://\S+`)

// Link returns the first link of the message.
func (m Message) Link() string { return linkPattern.FindString(m.Body) }

// Token returns the fragment of the message's link.
func (m Message) Token() string {
	_, token, _ := strings.Cut(m.Link(), "#")
	return token
}

// New returns a mail service that sends to outbox.
func New(t *testing.T, db *sql.DB, outbox *Outbox) *mail.Service {
	t.Helper()
	s, err := mail.New(mail.Options{
		DB: db, Sender: outbox, From: "Pentmax <pentmax@example.test>",
		InternalOrigin: InternalOrigin, PortalOrigin: PortalOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Drain runs the queued jobs of the given kinds until none is left.
func Drain(t *testing.T, db *sql.DB, handlers map[string]jobs.Handler) {
	t.Helper()
	w := jobs.NewWorker(db, jobs.Options{Backoff: func(int) time.Duration { return 0 }})
	for kind, h := range handlers {
		w.Handle(kind, h)
	}
	for range 1000 {
		ran, err := w.RunOne(t.Context(), "test")
		if err != nil {
			t.Fatal(err)
		}
		if !ran {
			return
		}
	}
	t.Fatal("jobs keep coming")
}
