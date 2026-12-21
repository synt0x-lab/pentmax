package mail

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/jobs"
)

type fakeSender struct {
	err  error
	to   []string
	msgs []string
}

func (f *fakeSender) Send(_ context.Context, to string, msg []byte) error {
	if f.err != nil {
		return f.err
	}
	f.to = append(f.to, to)
	f.msgs = append(f.msgs, string(msg))
	return nil
}

func testService(t *testing.T, sender Sender, now time.Time) *Service {
	t.Helper()
	s, err := New(Options{
		Sender: sender, From: "pentmax@example.com", InternalOrigin: "https://pentmax.example.com",
		PortalOrigin: "https://portal.example.com", Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func linkJob(t *testing.T, s *Service, template, link string, expires time.Time) jobs.Claimed {
	t.Helper()
	sealed, err := s.seal.seal(sealDomain+template, sealedLink{To: "ada@example.com", Link: link, Expires: expires})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(payload{Template: template, Sealed: sealed})
	return jobs.Claimed{Kind: JobKind, Payload: raw, Attempt: 1, MaxAttempts: maxAttempts}
}

func TestSendLinkMessages(t *testing.T) {
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		template, link, subject string
	}{
		{TemplatePasswordReset, "https://pentmax.example.com/reset-password#tok", "Reset your Pentmax password"},
		{TemplatePortalInvitation, "https://portal.example.com/portal/invite#tok", "Your invitation to the Pentmax client portal"},
	} {
		f := &fakeSender{}
		s := testService(t, f, now)
		res, err := s.Send(context.Background(), linkJob(t, s, tc.template, tc.link, now.Add(30*time.Minute)))
		if err != nil {
			t.Fatalf("%s: %v", tc.template, err)
		}
		if r, _ := res.(result); !r.Sent || len(f.to) != 1 || f.to[0] != "ada@example.com" {
			t.Fatalf("%s: result %+v, to %v", tc.template, res, f.to)
		}
		if !strings.Contains(f.msgs[0], tc.subject) || !strings.Contains(f.msgs[0], "28 November 2026, 10:30 UTC") ||
			!strings.Contains(strings.ReplaceAll(f.msgs[0], "=\r\n", ""), tc.link) {
			t.Fatalf("%s: message\n%s", tc.template, f.msgs[0])
		}
	}
}

// A link sealed by an earlier run of the server cannot be sent: the token
// is gone with the key, and nothing goes out.
func TestSendLinkSealedElsewhere(t *testing.T) {
	now := time.Now()
	f := &fakeSender{}
	earlier := testService(t, f, now)
	job := linkJob(t, earlier, TemplatePasswordReset, "https://x/#t", now.Add(time.Hour))
	_, err := testService(t, f, now).Send(context.Background(), job)
	if !jobs.IsPermanent(err) || !errors.Is(err, ErrSealedElsewhere) || len(f.to) != 0 {
		t.Fatalf("err = %v, sent %v", err, f.to)
	}
}

func TestSendSkipsExpiredLink(t *testing.T) {
	now := time.Now()
	f := &fakeSender{}
	s := testService(t, f, now)
	res, err := s.Send(context.Background(), linkJob(t, s, TemplatePasswordReset, "https://x/#t", now))
	if err != nil || len(f.to) != 0 {
		t.Fatalf("err = %v, sent %v", err, f.to)
	}
	if r, _ := res.(result); r.Skipped != "link_expired" {
		t.Fatalf("result = %+v", res)
	}
}

func TestSendRetriesTransientFailures(t *testing.T) {
	now := time.Now()
	s := testService(t, &fakeSender{err: errors.New("connection refused")}, now)
	job := linkJob(t, s, TemplatePasswordReset, "https://x/#t", now.Add(time.Hour))
	if _, err := s.Send(context.Background(), job); err == nil || jobs.IsPermanent(err) {
		t.Fatalf("first attempt: %v", err)
	}
	job.Attempt = job.MaxAttempts
	if _, err := s.Send(context.Background(), job); !jobs.IsPermanent(err) {
		t.Fatalf("last attempt: %v", err)
	}
	s = testService(t, &fakeSender{err: ErrNoSTARTTLS}, now)
	job = linkJob(t, s, TemplatePasswordReset, "https://x/#t", now.Add(time.Hour))
	if _, err := s.Send(context.Background(), job); !jobs.IsPermanent(err) {
		t.Fatalf("no STARTTLS: %v", err)
	}
}

func TestSendRejectsInvalidPayloads(t *testing.T) {
	s := testService(t, &fakeSender{}, time.Now())
	for _, raw := range []string{`{`, `{"template":"other"}`, `{"template":"vault_credential"}`, `{"template":"password_reset","sealed":"x"}`} {
		if _, err := s.Send(context.Background(), jobs.Claimed{Payload: json.RawMessage(raw), Attempt: 1, MaxAttempts: 9}); !jobs.IsPermanent(err) {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestNilServiceIsOff(t *testing.T) {
	var s *Service
	if s.Enabled() {
		t.Fatal("enabled")
	}
	if err := s.NotifyVaultCredential(context.Background(), nil, [16]byte{}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueInvitation(context.Background(), nil, "a@b.c", "t", time.Now()); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
}
