package server

import (
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

// TestSearchIsLimitedPerUser: the search route counts per user through the
// real router; other routes and other users
// are not affected, and the window frees the budget again.
func TestSearchIsLimitedPerUser(t *testing.T) {
	t.Parallel()
	fake := newFakeAuth()
	const tokenOther = "OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO"
	other := mustID("01900000-0000-7000-8000-0000000000b1")
	fake.sessions[tokenOther] = identity.Principal{
		UserID: other, Email: "pen@example.test", DisplayName: "Pen", Role: identity.RolePentester, State: identity.StateFull,
	}
	clock := &testClock{t: time.Unix(1_700_000_000, 0)}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, SPA: testSPA(),
		SearchRate: LoginRate{Limit: 2, Window: time.Minute}, SearchLimiterNow: clock.now,
	})
	e := &authEnv{h: s.Handler(), fake: fake, clock: clock, srv: s}
	search := func(token string) int {
		return e.do(t, http.MethodPost, "/api/internal/search", `{"query":"acme"}`,
			withCookie(token), withHeader("Sec-Fetch-Site", "same-origin")).Code
	}
	for range 2 {
		if code := search(tokenAdmin); code != http.StatusOK {
			t.Fatalf("within the limit = %d", code)
		}
	}
	rec := e.do(t, http.MethodPost, "/api/internal/search", `{"query":"acme"}`,
		withCookie(tokenAdmin), withHeader("Sec-Fetch-Site", "same-origin"))
	if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusTooManyRequests || p.Code != "rate_limited" ||
		rec.Header().Get("Retry-After") != "30" {
		t.Errorf("over the limit = %d %s Retry-After %q", rec.Code, rec.Body, rec.Header().Get("Retry-After"))
	}
	// Each user has a budget of their own.
	if code := search(tokenOther); code != http.StatusOK {
		t.Errorf("another user = %d, want its own budget", code)
	}
	if rec := e.do(t, http.MethodGet, "/api/internal/session", "", withCookie(tokenAdmin)); rec.Code != http.StatusOK {
		t.Errorf("another route = %d, not counted", rec.Code)
	}
	clock.advance(time.Minute)
	if code := search(tokenAdmin); code != http.StatusOK {
		t.Errorf("after the window = %d", code)
	}
	// Without a session the policy answers first; nothing is counted.
	if rec := e.do(t, http.MethodPost, "/api/internal/search", `{"query":"acme"}`, withHeader("Sec-Fetch-Site", "same-origin")); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous = %d", rec.Code)
	}
}
