package server

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/sarif"
)

// SarifExporter exports the findings of an engagement (sarif.Service). It
// takes the caller's query scope and records the export before it returns.
type SarifExporter interface {
	Export(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o sarif.Options) (sarif.File, error)
}

// noSarif is used without a database (unit tests): no engagements exist.
type noSarif struct{}

func (noSarif) Export(context.Context, policy.InternalScope, audit.Actor, id.ID, sarif.Options) (sarif.File, error) {
	return sarif.File{}, sarif.ErrNotFound
}

// sarifAPI implements /engagements/{id}/sarif.
type sarifAPI struct {
	svc   SarifExporter
	files *filesAPI
	log   *slog.Logger
}

func (a *sarifAPI) export(w http.ResponseWriter, r *http.Request, eid id.ID, drafts bool) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	a.files.extendDeadlines(w)
	f, err := a.svc.Export(r.Context(), sc, actorOf(r), eid, sarif.Options{IncludeDrafts: drafts})
	switch {
	case err == nil:
	case errors.Is(err, sarif.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
		return
	case errors.Is(err, sarif.ErrTooLarge):
		writeProblemCode(w, r, http.StatusConflict, codeExportTooLarge, "The findings hold too much text for one file.")
		return
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeProblem(w, r, http.StatusServiceUnavailable, "")
		return
	default:
		a.log.ErrorContext(r.Context(), "SARIF export failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/sarif+json")
	h.Set("Content-Length", strconv.Itoa(len(f.Content)))
	h.Set("Content-Disposition", contentDisposition("findings-"+eid.String()+".sarif"))
	h.Set("Content-Security-Policy", downloadCSP)
	h.Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(f.SHA256[:])+":")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write(f.Content); err != nil {
		// Headers are out: abort, so that the client sees a failed transfer.
		panic(http.ErrAbortHandler)
	}
}
