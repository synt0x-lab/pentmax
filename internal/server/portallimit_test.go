package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/ratelimit"
)

// TestPortalChangesAreLimited: every portal route that is not a plain read
// is either counted by the portal limiter or names the control that bounds
// it instead; the report download is counted too.
func TestPortalChangesAreLimited(t *testing.T) {
	t.Parallel()
	for pattern := range portalPolicies {
		method, _, _ := strings.Cut(pattern, " ")
		_, unlimited := portalUnlimited[pattern]
		switch {
		case portalLimited[pattern] && unlimited:
			t.Errorf("%s is in both lists", pattern)
		case method != http.MethodGet && !portalLimited[pattern] && !unlimited:
			t.Errorf("%s changes data but is neither limited nor exempt with a reason", pattern)
		}
	}
	for pattern := range portalLimited {
		if _, ok := portalPolicies[pattern]; !ok {
			t.Errorf("limited route %s does not exist", pattern)
		}
	}
	for pattern, why := range portalUnlimited {
		if _, ok := portalPolicies[pattern]; !ok || len(why) < 10 {
			t.Errorf("exempt route %s does not exist or has no reason", pattern)
		}
	}
	if !portalLimited["GET /api/portal/engagements/{engagementId}/reports/{reportId}/content"] {
		t.Error("the report download is not limited")
	}
}

func TestPortalLimiterAnswers429PerAccount(t *testing.T) {
	t.Parallel()
	now := time.Unix(0, 0)
	l := ratelimit.New(2, 10*time.Minute, func() time.Time { return now })
	served := 0
	h := limitPortal(l, slog.New(slog.DiscardHandler))(
		"POST /api/portal/engagements/{engagementId}/vault",
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { served++; w.WriteHeader(http.StatusCreated) }))
	carol, dave := mustID("01900000-0000-7000-8000-0000000000a1"), mustID("01900000-0000-7000-8000-0000000000a2")
	send := func(user id.ID) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/portal/engagements/x/vault", nil)
		req = req.WithContext(identity.WithPrincipal(req.Context(), identity.Principal{UserID: user, Role: identity.RoleClient, State: identity.StateFull}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for range 2 {
		if rec := send(carol); rec.Code != http.StatusCreated {
			t.Fatalf("within the limit = %d", rec.Code)
		}
	}
	rec := send(carol)
	if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusTooManyRequests || p.Code != "rate_limited" ||
		rec.Header().Get("Retry-After") != "300" {
		t.Errorf("over the limit = %d %s Retry-After %q", rec.Code, rec.Body, rec.Header().Get("Retry-After"))
	}
	if served != 2 {
		t.Errorf("handler ran %d times, want 2", served)
	}
	if rec := send(dave); rec.Code != http.StatusCreated {
		t.Errorf("another account = %d, want its own budget", rec.Code)
	}

	// Routes outside the list are not counted: carol, out of budget, still
	// reads.
	read := limitPortal(l, slog.New(slog.DiscardHandler))("GET /api/portal/engagements",
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/portal/engagements", nil)
	req = req.WithContext(identity.WithPrincipal(req.Context(), identity.Principal{UserID: carol, Role: identity.RoleClient, State: identity.StateFull}))
	rec = httptest.NewRecorder()
	read.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("unlimited read = %d", rec.Code)
	}
}
