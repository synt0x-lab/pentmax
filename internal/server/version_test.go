package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/buildinfo"
	"github.com/synt0x-lab/pentmax/internal/config"
)

const testRevision = "0123456789abcdef0123456789abcdef01234567"

func TestSourceURL(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		info buildinfo.Info
		want string
	}{
		"release":           {buildinfo.Info{Version: "v0.1.0", Revision: testRevision}, repositoryURL + "/tree/v0.1.0"},
		"release candidate": {buildinfo.Info{Version: "v0.1.0-rc.1", Revision: testRevision}, repositoryURL + "/tree/v0.1.0-rc.1"},
		"dev with commit":   {buildinfo.Info{Version: "dev", Revision: testRevision}, repositoryURL + "/tree/" + testRevision},
		"pseudo-version": {
			buildinfo.Info{Version: "v0.0.0-20261209123456-0123456789ab", Revision: testRevision},
			repositoryURL + "/tree/" + testRevision,
		},
		"modified":         {buildinfo.Info{Version: "v0.1.0", Revision: testRevision, Modified: true}, repositoryURL},
		"nothing known":    {buildinfo.Info{Version: "dev"}, repositoryURL},
		"odd revision":     {buildinfo.Info{Version: "dev", Revision: "../../evil"}, repositoryURL},
		"odd version":      {buildinfo.Info{Version: "v1.0.0/../../x"}, repositoryURL},
		"version with sha": {buildinfo.Info{Version: "v1.2.3", Revision: "abc"}, repositoryURL + "/tree/v1.2.3"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := sourceURL(tc.info); got != tc.want {
				t.Errorf("sourceURL = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSystemVersion: an internal user reads the version of the running
// binary; without a session the route answers 401 (the authorization matrix
// covers the other principals).
func TestSystemVersion(t *testing.T) {
	t.Parallel()
	const path = "/api/internal/system/version"
	auth := newFakeAuth()
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{Sessions: auth, Auth: auth, SPA: testSPA()})
	e := &authEnv{h: s.Handler(), fake: auth, srv: s}

	rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	var got internalapi.SystemVersion
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	info := buildinfo.Get()
	if got.Version != info.Version || got.GoVersion != info.GoVersion || got.SourceUrl != sourceURL(info) {
		t.Errorf("got %+v, build %+v", got, info)
	}

	if rec := e.do(t, http.MethodGet, path, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session: status %d", rec.Code)
	}
}
