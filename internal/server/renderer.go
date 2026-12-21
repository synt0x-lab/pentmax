package server

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/render"
)

// RendererChecker checks the renderer container (render.Client).
type RendererChecker interface {
	SelfTestRun(ctx context.Context) (render.SelfTest, error)
}

// codeNotConfigured: no renderer URL is configured.
const codeNotConfigured = "not_configured"

// rendererCheckTimeout bounds one check from the status page.
const rendererCheckTimeout = 30 * time.Second

// rendererAPI implements GET /system/renderer for admins. Checks are
// serialized: the renderer renders one document at a time, and a second
// admin's click waits instead of making the renderer answer "busy".
type rendererAPI struct {
	renderer RendererChecker // nil: not configured
	mu       sync.Mutex
	now      func() time.Time
}

func (a *rendererAPI) status(w http.ResponseWriter, r *http.Request) {
	out := internalapi.RendererStatus{Configured: a.renderer != nil}
	if a.renderer == nil {
		out.Code = pointerTo(codeNotConfigured)
		out.CheckedAt = a.now().UTC()
		writeJSON(w, http.StatusOK, out)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), rendererCheckTimeout)
	defer cancel()
	res, err := a.renderer.SelfTestRun(ctx)
	out.CheckedAt = a.now().UTC()
	if res.Version.Renderer != "" || res.Version.Typst != "" {
		out.RendererVersion = pointerTo(res.Version.Renderer)
		out.TypstVersion = pointerTo(res.Version.Typst)
		out.PandocVersion = pointerTo(res.Version.Pandoc)
	}
	if err != nil {
		// The code only: details can name internal addresses.
		out.Code = pointerTo(render.CodeOf(err))
		writeJSON(w, http.StatusOK, out)
		return
	}
	out.Ok = true
	out.DurationMs = pointerTo(int(res.Duration.Milliseconds()))
	out.PdfBytes = pointerTo(int(res.Bytes))
	out.PdfSha256 = pointerTo(res.SHA256)
	writeJSON(w, http.StatusOK, out)
}

// pointerTo returns a pointer to v (optional response fields).
func pointerTo[T any](v T) *T { return &v }
