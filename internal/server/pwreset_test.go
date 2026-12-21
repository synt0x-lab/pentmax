package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/pwreset"
	"github.com/synt0x-lab/pentmax/internal/session"
)

type fakeResetter struct {
	available bool
	mu        sync.Mutex
	requests  []string
	resets    []string
}

func (f *fakeResetter) Available() bool { return f.available }

func (f *fakeResetter) Request(_ context.Context, s identity.Surface, email string, _ session.Meta) error {
	if !f.available {
		return pwreset.ErrUnavailable
	}
	if _, ok := auth.NormalizeEmail(email); !ok {
		return pwreset.ErrInvalidEmail
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, s.String()+" "+email)
	return nil
}

func (f *fakeResetter) Reset(_ context.Context, s identity.Surface, token, password string, _ session.Meta) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resets = append(f.resets, s.String()+" "+token)
	switch {
	case token != "good":
		return pwreset.ErrInvalidToken
	case len(password) < 12:
		return &auth.PolicyError{Violations: []string{"too_short"}}
	}
	return nil
}

func resetServer(t *testing.T, f *fakeResetter, limit int) http.Handler {
	t.Helper()
	return New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		PasswordReset: f, LoginRate: LoginRate{Limit: limit, Window: time.Hour},
	}).Handler()
}

func postJSON(t *testing.T, h http.Handler, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// The request endpoint answers every well-formed address alike: same status,
// same (empty) body. Which addresses have accounts is decided later, by the
// worker.
func TestPasswordResetRequestAnswersAlike(t *testing.T) {
	t.Parallel()
	f := &fakeResetter{available: true}
	h := resetServer(t, f, 100)
	for _, surface := range []string{"internal", "portal"} {
		var first string
		for _, email := range []string{"ada@example.test", "nobody@example.test"} {
			resp := postJSON(t, h, "/api/"+surface+"/password-reset", `{"email":"`+email+`"}`)
			if resp.Code != http.StatusAccepted {
				t.Fatalf("%s %s: %d %s", surface, email, resp.Code, resp.Body)
			}
			got := resp.Body.String() + "|" + resp.Header().Get("Content-Type")
			if first == "" {
				first = got
			} else if got != first {
				t.Fatalf("%s: responses differ: %q vs %q", surface, first, got)
			}
		}
	}
	if len(f.requests) != 4 || f.requests[2] != "portal ada@example.test" {
		t.Fatalf("requests = %v", f.requests)
	}
	if resp := postJSON(t, h, "/api/internal/password-reset", `{"email":"no-at-sign"}`); resp.Code != http.StatusBadRequest {
		t.Fatalf("malformed: %d", resp.Code)
	}
	resp := do(t, h, http.MethodGet, "/api/portal/password-reset", nil)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"available":true`) {
		t.Fatalf("availability: %d %s", resp.Code, resp.Body)
	}
}

func TestPasswordResetUnavailable(t *testing.T) {
	t.Parallel()
	h := resetServer(t, &fakeResetter{}, 100)
	resp := do(t, h, http.MethodGet, "/api/internal/password-reset", nil)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"available":false`) {
		t.Fatalf("availability: %d %s", resp.Code, resp.Body)
	}
	resp = postJSON(t, h, "/api/internal/password-reset", `{"email":"ada@example.test"}`)
	if p := decodeProblem(t, resp); resp.Code != http.StatusNotFound || p.Code != codePasswordResetUnavailable {
		t.Fatalf("request: %d %+v", resp.Code, p)
	}
}

func TestPasswordResetConfirm(t *testing.T) {
	t.Parallel()
	f := &fakeResetter{available: true}
	h := resetServer(t, f, 100)
	if resp := postJSON(t, h, "/api/portal/password-reset/confirm", `{"token":"good","password":"a long enough phrase"}`); resp.Code != http.StatusNoContent {
		t.Fatalf("good: %d %s", resp.Code, resp.Body)
	}
	resp := postJSON(t, h, "/api/internal/password-reset/confirm", `{"token":"bad","password":"a long enough phrase"}`)
	if p := decodeProblem(t, resp); resp.Code != http.StatusNotFound || p.Code != codePasswordResetInvalid {
		t.Fatalf("bad token: %d %+v", resp.Code, p)
	}
	resp = postJSON(t, h, "/api/internal/password-reset/confirm", `{"token":"good","password":"short"}`)
	if p := decodeProblem(t, resp); resp.Code != http.StatusBadRequest || p.Code != codePasswordPolicy {
		t.Fatalf("weak: %d %+v", resp.Code, p)
	}
	if f.resets[0] != "portal good" || f.resets[1] != "internal bad" {
		t.Fatalf("resets = %v", f.resets)
	}
}

// Requests and confirmations count towards the per-client attempt limit of
// sign-ins: nobody can probe tokens or flood the queue from one address.
func TestPasswordResetRateLimited(t *testing.T) {
	t.Parallel()
	f := &fakeResetter{available: true}
	h := resetServer(t, f, 2)
	_ = postJSON(t, h, "/api/internal/password-reset", `{"email":"ada@example.test"}`)
	_ = postJSON(t, h, "/api/portal/password-reset/confirm", `{"token":"x","password":"y"}`)
	resp := postJSON(t, h, "/api/internal/password-reset", `{"email":"ada@example.test"}`)
	if resp.Code != http.StatusTooManyRequests || resp.Header().Get("Retry-After") == "" {
		t.Fatalf("third attempt: %d", resp.Code)
	}
	if len(f.requests) != 1 {
		t.Fatalf("requests past the limit reached the service: %v", f.requests)
	}
}
