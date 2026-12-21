//go:build integration

package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// portalClient creates a client with an engagement in testing (visible on
// the portal) and a draft (not visible), and a contact with an e-mail
// address. It returns the client, the contact and the two engagements.
func (s *stack) portalClient(t *testing.T, email string) (cid, kid, visible, draft id.ID) {
	t.Helper()
	cid = s.created(t, s.admin, "/api/internal/clients", fmt.Sprintf(`{"name":"Client %s"}`, mustNewID(t)))
	kid = s.created(t, s.admin, "/api/internal/clients/"+cid.String()+"/contacts",
		fmt.Sprintf(`{"name":"Carol","email":%q}`, email))
	visible = s.created(t, s.admin, "/api/internal/engagements",
		fmt.Sprintf(`{"client_id":%q,"name":"Visible","owner_id":%q}`, cid, s.peteID))
	draft = s.created(t, s.admin, "/api/internal/engagements",
		fmt.Sprintf(`{"client_id":%q,"name":"Draft","owner_id":%q}`, cid, s.peteID))
	if _, err := s.db.ExecContext(t.Context(),
		"UPDATE engagements SET state = 'testing', state_changed_at = NOW(6) WHERE id = ?", visible); err != nil {
		t.Fatal(err)
	}
	return cid, kid, visible, draft
}

// postPortal sends a JSON request to the portal API without a session and
// returns the response.
func (s *stack) postPortal(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.srv.Handler().ServeHTTP(rec, req)
	return rec
}

// TestPortalRoutesOnTheRealStack is the portal's counterpart of
// TestScopedRoutesOnTheRealStack: an invitation accepted through
// the API yields a portal account linked to one client, and every route of
// a portal object kind answers with the own client's objects only. Another
// client's object answers exactly like a missing one.
func TestPortalRoutesOnTheRealStack(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	acme, kid, own, draft := s.portalClient(t, "carol@example.test")
	_, _, foreign, _ := s.portalClient(t, "dave@example.test")

	// Invite and accept through the API.
	code, out := s.do(t, s.admin, http.MethodPost,
		"/api/internal/clients/"+acme.String()+"/contacts/"+kid.String()+"/invitation", "", nil, "")
	var inv struct {
		Token string `json:"token"`
	}
	if code != http.StatusCreated || json.Unmarshal(out, &inv) != nil || inv.Token == "" {
		t.Fatalf("invite = %d %s", code, out)
	}
	if rec := s.postPortal(t, "/api/portal/invitation/inspect", `{"token":"`+strings.Repeat("A", 43)+`"}`); rec.Code != http.StatusNotFound ||
		!strings.Contains(rec.Body.String(), "invitation_invalid") {
		t.Errorf("inspect unknown = %d %s", rec.Code, rec.Body)
	}
	if rec := s.postPortal(t, "/api/portal/invitation/inspect", `{"token":"`+inv.Token+`"}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "carol@example.test") {
		t.Errorf("inspect = %d %s", rec.Code, rec.Body)
	}
	rec := s.postPortal(t, "/api/portal/invitation/accept",
		`{"token":"`+inv.Token+`","password":"violet otter balances 42 teacups","display_name":"Carol"}`)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"pending_step":"mfa_enrolment"`) ||
		!strings.Contains(rec.Header().Get("Set-Cookie"), session.CookieName+"=") {
		t.Fatalf("accept = %d %s (cookie %q)", rec.Code, rec.Body, rec.Header().Get("Set-Cookie"))
	}
	if rec := s.postPortal(t, "/api/portal/invitation/accept",
		`{"token":"`+inv.Token+`","password":"violet otter balances 42 teacups","display_name":"Mallory"}`); rec.Code != http.StatusNotFound {
		t.Errorf("replayed accept = %d %s", rec.Code, rec.Body)
	}

	// The partial session cannot read data; a full one (as after the second
	// factor is set up) can.
	partial := strings.TrimPrefix(strings.Split(rec.Header().Get("Set-Cookie"), ";")[0], session.CookieName+"=")
	if code, _ := s.do(t, partial, http.MethodGet, "/api/portal/engagements", "", nil, ""); code != http.StatusUnauthorized {
		t.Errorf("partial session list = %d", code)
	}
	var uid id.ID
	if err := s.db.QueryRowContext(t.Context(), "SELECT user_id FROM client_contacts WHERE id = ?", kid).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	// As after the set-up of the second factor.
	dbtest.AddMFAFactor(t, s.db, uid)
	carol, err := s.sessions.Create(t.Context(), store.New(s.db), uid, session.Full(time.Now()), session.Meta{ClientIP: "203.0.113.9"})
	if err != nil {
		t.Fatal(err)
	}

	code, out = s.do(t, carol, http.MethodGet, "/api/portal/engagements", "", nil, "")
	var list struct {
		Engagements []struct {
			ID id.ID `json:"id"`
		} `json:"engagements"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &list) != nil || len(list.Engagements) != 1 || list.Engagements[0].ID != own {
		t.Errorf("list = %d %s; want only %s", code, out, own)
	}
	for _, leak := range []string{foreign.String(), draft.String(), "owner", "notes", "description"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("list mentions %q: %s", leak, out)
		}
	}

	// Every portal object kind has fixtures (portalKinds); every route of a
	// kind runs the same checks, and the foreign client's engagement and the
	// own draft must not change at all.
	kinds := s.portalKinds(t, carol, own, foreign, draft)
	before := map[id.ID]string{foreign: s.snapshot(t.Context(), t, foreign), draft: s.snapshot(t.Context(), t, draft)}
	s.checkPortalRoutes(t, carol, own, foreign, draft, kinds)
	for _, k := range sortedKindNames(kinds) {
		if kinds[k].after != nil {
			kinds[k].after(t)
		}
	}
	for eid, want := range before {
		if got := s.snapshot(t.Context(), t, eid); got != want {
			t.Errorf("engagement %s changed through the portal:\nbefore:\n%s\nafter:\n%s", eid, want, got)
		}
	}
	// Revoking the access ends the session at once.
	code, out = s.do(t, s.admin, http.MethodPost,
		"/api/internal/clients/"+acme.String()+"/contacts/"+kid.String()+"/portal-access/revoke", "", nil, "")
	if code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s", code, out)
	}
	if code, _ := s.do(t, carol, http.MethodGet, "/api/portal/engagements", "", nil, ""); code != http.StatusUnauthorized {
		t.Errorf("list after revocation = %d", code)
	}
}

func stripRequestID(t *testing.T, body []byte) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return string(body)
	}
	delete(m, "request_id")
	b, _ := json.Marshal(m)
	return string(b)
}

// jsonText encodes b as a JSON string.
func jsonText(t *testing.T, b []byte) string {
	t.Helper()
	out, err := json.Marshal(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// insertQuestionnaire writes a questionnaire of the example template into
// engagement eid directly, bypassing the state rules of sending; submitted
// makes it a submitted one. Its version is 1.
func (s *stack) insertQuestionnaire(t *testing.T, eid id.ID, submitted bool) id.ID {
	t.Helper()
	qid := mustNewID(t)
	state, by, at := "open", id.NullID{}, sql.NullTime{}
	if submitted {
		state, by, at = "submitted", id.NullID{ID: s.adminID, Valid: true}, sql.NullTime{Time: time.Now().UTC(), Valid: true}
	}
	if _, err := s.db.ExecContext(t.Context(), `INSERT INTO questionnaires
		(id, engagement_id, title, schema_text, answers, state, sent_by, sent_at, submitted_by, submitted_at)
		VALUES (?, ?, 'Scoping', ?, '{}', ?, ?, NOW(6), ?, ?)`,
		qid, eid, string(questionnaire.Example()), state, s.adminID, by, at); err != nil {
		t.Fatal(err)
	}
	return qid
}

// questionnaireETag returns the current ETag of a questionnaire.
func (s *stack) questionnaireETag(t *testing.T, qid id.ID) string {
	t.Helper()
	var v uint32
	if err := s.db.QueryRowContext(t.Context(), "SELECT version FROM questionnaires WHERE id = ?", qid).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`"%d"`, v)
}
