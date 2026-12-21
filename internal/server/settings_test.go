package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/settings"
)

// fakeSettings stores the settings in memory.
type fakeSettings struct {
	s       settings.Settings
	updates int
}

func (f *fakeSettings) Get(context.Context) (settings.Settings, error) { return f.s, nil }

func (f *fakeSettings) Update(_ context.Context, _ audit.Actor, version uint32, in settings.Input) (settings.Settings, error) {
	if version != f.s.Version {
		return settings.Settings{}, settings.ErrVersionMismatch
	}
	f.updates++
	f.s.ReviewRequired, f.s.Version = in.ReviewRequired, f.s.Version+1
	f.s.UpdatedBy = &settings.Ref{ID: testUserID, Name: "<b>ada</b>"}
	return f.s, nil
}

// TestSettingsRoutes: every internal user reads the settings; changing
// them needs a recent password confirmation and the current version; the
// list of findings reports the setting.
func TestSettingsRoutes(t *testing.T) {
	t.Parallel()
	fake := newFakeAuth()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	const tokenFresh = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
	fresh := fake.sessions[tokenAdmin]
	fresh.AuthenticatedAt = now.Add(-time.Minute)
	fake.sessions[tokenFresh] = fresh
	fs := &fakeSettings{s: settings.Settings{Version: 1}}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Settings: fs, Findings: &fakeFindings{}, SPA: testSPA(), Now: func() time.Time { return now },
	})
	e := &authEnv{h: s.Handler(), fake: fake, srv: s}
	const path = "/api/internal/settings"

	rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdmin))
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"1"` || !strings.Contains(rec.Body.String(), `"review_required":false`) {
		t.Fatalf("get = %d %s", rec.Code, rec.Body)
	}
	body := `{"review_required":true}`
	if rec := e.do(t, http.MethodPut, path, body, withCookie(tokenFresh)); rec.Code != http.StatusPreconditionRequired {
		t.Errorf("without If-Match = %d", rec.Code)
	}
	rec = e.do(t, http.MethodPut, path, body, withCookie(tokenAdmin), withHeader("If-Match", `"1"`))
	var p map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if rec.Code != http.StatusForbidden || p["code"] != codeReauthRequired || fs.updates != 0 {
		t.Errorf("without re-authentication = %d %v", rec.Code, p)
	}
	if rec := e.do(t, http.MethodPut, path, `{"review_required":true,"x":1}`, withCookie(tokenFresh), withHeader("If-Match", `"1"`)); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown member = %d", rec.Code)
	}
	rec = e.do(t, http.MethodPut, path, body, withCookie(tokenFresh), withHeader("If-Match", `"1"`))
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"2"` || !strings.Contains(rec.Body.String(), `"review_required":true`) ||
		strings.ContainsAny(rec.Body.String(), "<>") {
		t.Errorf("update = %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(t, http.MethodPut, path, body, withCookie(tokenFresh), withHeader("If-Match", `"1"`)); rec.Code != http.StatusPreconditionFailed {
		t.Errorf("stale = %d", rec.Code)
	}
	rec = e.do(t, http.MethodGet, "/api/internal/engagements/"+scopedOwn.String()+"/findings", "", withCookie(tokenAdmin))
	if !strings.Contains(rec.Body.String(), `"review_required":true`) {
		t.Errorf("finding list = %s", rec.Body)
	}
}
