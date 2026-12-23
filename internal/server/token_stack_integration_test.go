//go:build integration

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// bearer sends one request with an API token through the full handler
// chain.
func (s *stack) bearer(t *testing.T, token, method, target, contentType string, body []byte) (int, []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, bytes.NewReader(body))
	if len(body) > 0 {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// newToken creates a token of the session's user through the API.
func (s *stack) newToken(t *testing.T, session, scope string) (id.ID, string) {
	t.Helper()
	code, out := s.do(t, session, http.MethodPost, "/api/internal/session/tokens", "",
		[]byte(`{"name":"CI","scope":"`+scope+`","expires_in_days":7}`), "")
	var v struct {
		Token struct {
			ID id.ID `json:"id"`
		} `json:"token"`
		Secret string `json:"secret"`
	}
	if code != http.StatusCreated || json.Unmarshal(out, &v) != nil || v.Token.ID.IsZero() || !strings.HasPrefix(v.Secret, "pmx_") {
		t.Fatalf("create token = %d: %s", code, out)
	}
	return v.Token.ID, v.Secret
}

// TestTokensOnTheRealStack: API tokens reach the token routes only, within
// their scope and the engagements of their user, and every change they make
// is audited with source token and the token's identifier.
func TestTokensOnTheRealStack(t *testing.T) {
	s := newStack(t)
	mine := s.newGraph(t, s.peteID, s.pete)
	theirs := s.newGraph(t, s.paul, s.admin)
	writeID, write := s.newToken(t, s.pete, "write")
	_, read := s.newToken(t, s.pete, "read")
	base := "/api/internal/engagements/" + mine["id"].String()
	foreign := "/api/internal/engagements/" + theirs["id"].String()

	// Reads: the token sees what its user sees, and nothing else.
	code, out := s.bearer(t, read, http.MethodGet, "/api/internal/engagements", "", nil)
	if code != http.StatusOK || !strings.Contains(string(out), mine["id"].String()) || strings.Contains(string(out), theirs["id"].String()) {
		t.Fatalf("list engagements = %d: %s", code, out)
	}
	for _, target := range []string{
		base, base + "/scope", base + "/findings", base + "/sarif", base + "/findings/" + mine["findingId"].String(),
		base + "/findings/" + mine["findingId"].String() + "/evidence",
	} {
		if code, out := s.bearer(t, read, http.MethodGet, target, "", nil); code != http.StatusOK {
			t.Errorf("GET %s = %d: %s", target, code, out)
		}
	}
	for _, target := range []string{foreign, foreign + "/findings", foreign + "/sarif", foreign + "/findings/" + theirs["findingId"].String()} {
		if code, _ := s.bearer(t, write, http.MethodGet, target, "", nil); code != http.StatusNotFound {
			t.Errorf("GET %s (not assigned) = %d", target, code)
		}
	}

	// Routes outside the token routes, and token management, do not exist
	// for a token.
	for _, target := range []string{
		"/api/internal/clients", "/api/internal/session", "/api/internal/session/tokens",
		base + "/files", base + "/vault", "/api/internal/users",
	} {
		if code, _ := s.bearer(t, write, http.MethodGet, target, "", nil); code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", target, code)
		}
	}

	// Writes need a write token.
	if code, _ := s.bearer(t, read, http.MethodPost, base+"/findings", "", []byte(findingBody)); code != http.StatusNotFound {
		t.Errorf("create finding with a read token = %d", code)
	}
	code, out = s.bearer(t, write, http.MethodPost, base+"/findings", "", []byte(findingBody))
	if code != http.StatusCreated {
		t.Fatalf("create finding = %d: %s", code, out)
	}
	var f struct {
		ID id.ID `json:"id"`
	}
	_ = json.Unmarshal(out, &f)
	code, out = s.bearer(t, write, http.MethodPost,
		base+"/findings/"+f.ID.String()+"/evidence?filename=shot.png", "application/octet-stream", s.png)
	if code != http.StatusCreated {
		t.Fatalf("upload evidence = %d: %s", code, out)
	}
	if code, _ := s.bearer(t, write, http.MethodPost, foreign+"/findings", "", []byte(findingBody)); code != http.StatusNotFound {
		t.Errorf("create finding in an engagement not assigned = %d", code)
	}

	// The audit trail names the token.
	for _, action := range []string{audit.ActionFindingCreate, audit.ActionFileUpload} {
		var found bool
		for _, ev := range audittest.Events(t, s.db) {
			if ev.Action == action && ev.ActorID == s.peteID && ev.Source == audit.SourceToken {
				found = ev.Details[audit.DetailTokenID] == writeID.String()
			}
		}
		if !found {
			t.Errorf("no %s event with source token and token_id %s", action, writeID)
		}
	}

	// A cookie and a token together are refused.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/internal/engagements", nil)
	req.Header.Set("Authorization", "Bearer "+read)
	withCookie(s.pete)(req)
	rec := httptest.NewRecorder()
	s.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("cookie and token = %d", rec.Code)
	}

	// Revoked: the token stops working at once.
	if code, out := s.do(t, s.pete, http.MethodDelete, "/api/internal/session/tokens/"+writeID.String(), "", nil, ""); code != http.StatusNoContent {
		t.Fatalf("revoke = %d: %s", code, out)
	}
	if code, _ := s.bearer(t, write, http.MethodGet, "/api/internal/engagements", "", nil); code != http.StatusUnauthorized {
		t.Errorf("revoked token = %d", code)
	}
	if code, _ := s.bearer(t, read, http.MethodGet, "/api/internal/engagements", "", nil); code != http.StatusOK {
		t.Errorf("the other token = %d", code)
	}
}
