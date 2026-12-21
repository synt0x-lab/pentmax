//go:build integration

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/id"
)

// frozenExceptions are the changes of an engagement's routes that a closed
// or cancelled engagement still takes or refuses for its own reason, with
// the status they answer on the graph. Every other change answers 409
// engagement_state and changes nothing.
var frozenExceptions = map[string]int{
	// The team and the purge stay; the graph's engagement is not named
	// "x" (the fixture), and a closed engagement has no transitions.
	"PUT /api/internal/engagements/{id}/assignments/{userId}":    http.StatusNoContent,
	"DELETE /api/internal/engagements/{id}/assignments/{userId}": http.StatusNoContent,
	"POST /api/internal/engagements/{id}/purge":                  http.StatusBadRequest,
	"POST /api/internal/engagements/{id}/transitions":            http.StatusConflict,
	// Only a draft is deleted outright.
	"DELETE /api/internal/engagements/{id}": http.StatusConflict,
	// A pending import may be discarded.
	"DELETE /api/internal/engagements/{id}/imports/{importId}": http.StatusNoContent,
	// A published version may be withdrawn; the graph's is not published.
	"POST /api/internal/engagements/{id}/reports/{reportId}/withdraw": http.StatusConflict,
	// Revealing changes nothing; a closed engagement's secrets are
	// shredded, which the fixture does not do.
	"POST /api/internal/engagements/{id}/vault/{entryId}/reveal": http.StatusOK,
	// Saving a finding as a library template changes the library, not the
	// engagement.
	"POST /api/internal/engagements/{id}/findings/{findingId}/template": http.StatusCreated,
	// The contract checks the publication before the engagement's state;
	// the graph's finding is not published (a published one answers
	// engagement_state).
	"POST /api/internal/engagements/{id}/findings/{findingId}/remediation": http.StatusConflict,
}

// frozenFixtures are the requests of engagement changes that are not
// scoped routes of TestScopedRoutesOnTheRealStack.
var frozenFixtures = map[string]scopedFixture{
	"PUT /api/internal/engagements/{id}": {
		body: `{"name":"Renamed","description":"","report_locale":"en","owner_id":"{ownerId}"}`, ifMatch: `"1"`,
	},
	"DELETE /api/internal/engagements/{id}":                      {ifMatch: `"1"`},
	"PUT /api/internal/engagements/{id}/assignments/{userId}":    {},
	"DELETE /api/internal/engagements/{id}/assignments/{userId}": {},
	"POST /api/internal/engagements/{id}/purge":                  {body: `{"confirm_name":"x"}`, ifMatch: `"1"`},
}

// TestClosedEngagementIsReadOnly sends every change of an engagement's
// routes to a closed and to a cancelled engagement on the real stack: each
// answers 409 engagement_state and leaves every row of the engagement as
// it was, apart from the listed exceptions. A new route is covered
// without being listed.
func TestClosedEngagementIsReadOnly(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	bodies := s.stackBodies()
	var reqs []stackRequest
	for _, r := range s.srv.Routes() {
		method, path, _ := strings.Cut(r.Pattern, " ")
		if method == http.MethodGet || !strings.HasPrefix(path, "/api/internal/engagements/{id}") {
			continue
		}
		fx, ok := scopedFixtures[r.Pattern]
		if !ok {
			fx, ok = frozenFixtures[r.Pattern]
		}
		if !ok {
			t.Errorf("route %q: add a request fixture to frozenFixtures", r.Pattern)
			continue
		}
		raw := []byte(fx.body)
		if b, ok := bodies[r.Pattern]; ok {
			raw = b
		}
		reqs = append(reqs, stackRequest{method: method, path: path, fx: fx, raw: raw})
	}
	if len(reqs) < 50 {
		t.Fatalf("only %d engagement changes", len(reqs))
	}
	for _, state := range []string{"closed", "cancelled"} {
		for _, r := range reqs {
			t.Run(state+" "+r.method+" "+r.path, func(t *testing.T) {
				t.Parallel()
				s.checkFrozen(t, r, state)
			})
		}
	}
}

// checkFrozen runs one request of TestClosedEngagementIsReadOnly.
func (s *stack) checkFrozen(t *testing.T, r stackRequest, state string) {
	t.Helper()
	pattern := r.method + " " + r.path
	g := s.newGraph(t, s.adminID, s.admin)
	g["userId"], g["ownerId"] = s.peteID, s.adminID
	s.setState(t, g["id"], state)
	before := s.snapshot(t.Context(), t, g["id"])
	code, out := s.do(t, s.admin, r.method, r.target(func(_ int, k string) id.ID { return g[k] }),
		r.fx.contentType, r.body(g), r.fx.ifMatch)
	if want, ok := frozenExceptions[pattern]; ok {
		if code != want {
			t.Errorf("%s on a %s engagement = %d %s, want %d", pattern, state, code, out, want)
		}
		return
	}
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(out, &p)
	if code != http.StatusConflict || p.Code != codeEngagementState {
		t.Errorf("%s on a %s engagement = %d %s, want 409 %s", pattern, state, code, out, codeEngagementState)
	}
	if after := s.snapshot(context.Background(), t, g["id"]); after != before {
		t.Errorf("%s changed the %s engagement:\nbefore:\n%s\nafter:\n%s", pattern, state, before, after)
	}
}
