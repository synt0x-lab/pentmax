package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/render"
)

type fakeRenderer struct {
	res render.SelfTest
	err error
}

func (f fakeRenderer) SelfTestRun(context.Context) (render.SelfTest, error) { return f.res, f.err }

// TestRendererStatus: admins see the outcome of a check; codes only, never
// the client's error details (they can name internal addresses).
func TestRendererStatus(t *testing.T) {
	t.Parallel()
	const path = "/api/internal/system/renderer"
	version := render.Version{Renderer: "1.0.0", Typst: "typst 0.15.1 (9dfd3a08)"}
	for name, tc := range map[string]struct {
		renderer   RendererChecker
		configured bool
		ok         bool
		code       string
	}{
		"not configured": {nil, false, false, codeNotConfigured},
		"ok": {fakeRenderer{res: render.SelfTest{
			Version: version, Duration: 420 * time.Millisecond, Bytes: 9000, SHA256: strings.Repeat("ab", 32),
		}}, true, true, ""},
		"unreachable": {fakeRenderer{err: &render.Error{Code: render.CodeUnavailable, Detail: "dial tcp 172.20.0.5:8090: refused"}}, true, false, render.CodeUnavailable},
		"bad token":   {fakeRenderer{res: render.SelfTest{}, err: &render.Error{Code: render.CodeUnauthorized}}, true, false, render.CodeUnauthorized},
		"timeout":     {fakeRenderer{res: render.SelfTest{Version: version}, err: &render.Error{Code: render.CodeTimeout}}, true, false, render.CodeTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakeAuth()
			s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
				Sessions: fake, Auth: fake, SPA: testSPA(), Renderer: tc.renderer,
			})
			e := &authEnv{h: s.Handler(), fake: fake, srv: s}
			rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdmin))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d %s", rec.Code, rec.Body)
			}
			if strings.Contains(rec.Body.String(), "172.20") {
				t.Errorf("response leaks error details: %s", rec.Body)
			}
			var got internalapi.RendererStatus
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			code := ""
			if got.Code != nil {
				code = *got.Code
			}
			if got.Configured != tc.configured || got.Ok != tc.ok || code != tc.code || got.CheckedAt.IsZero() {
				t.Errorf("got %s", rec.Body)
			}
			if tc.ok && (got.DurationMs == nil || *got.DurationMs != 420 || got.TypstVersion == nil || *got.PdfBytes != 9000) {
				t.Errorf("details missing: %s", rec.Body)
			}
		})
	}
}
