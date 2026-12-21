package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/toolimport"
)

// Tool imports.
const (
	patternImportUpload = "POST /api/internal/engagements/{id}/imports"
	codeImportInvalid   = "import_invalid"
	codeImportBusy      = "import_busy"
	// importBusyRetry is the Retry-After of 503 import_busy, in seconds.
	importBusyRetry = 10
)

// ImportAdmin reads tool output into imports and applies them
// (toolimport.Service). Every method takes the caller's query scope.
type ImportAdmin interface {
	List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]toolimport.Summary, error)
	Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, filename string, body io.Reader) (toolimport.Preview, error)
	Get(ctx context.Context, sc policy.InternalScope, eid, iid id.ID) (toolimport.Preview, error)
	Discard(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, iid id.ID) error
	Apply(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, iid id.ID, sel toolimport.Selection) (toolimport.Applied, error)
	MaxBytes() int64
}

// noImports is used without a database (unit tests): nothing exists.
type noImports struct{}

func (noImports) List(context.Context, policy.InternalScope, id.ID) ([]toolimport.Summary, error) {
	return nil, toolimport.ErrNotFound
}

func (noImports) Create(context.Context, policy.InternalScope, audit.Actor, id.ID, string, io.Reader) (toolimport.Preview, error) {
	return toolimport.Preview{}, toolimport.ErrNotFound
}

func (noImports) Get(context.Context, policy.InternalScope, id.ID, id.ID) (toolimport.Preview, error) {
	return toolimport.Preview{}, toolimport.ErrNotFound
}

func (noImports) Discard(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	return toolimport.ErrNotFound
}

func (noImports) Apply(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, toolimport.Selection) (toolimport.Applied, error) {
	return toolimport.Applied{}, toolimport.ErrNotFound
}

func (noImports) MaxBytes() int64 { return 0 }

// importsAPI implements the import routes of the internal API, open to
// internal users and limited by the service to engagements within their
// scope. Uploads use the raw upload protocol of files.
type importsAPI struct {
	svc   ImportAdmin
	files *filesAPI
	log   *slog.Logger
}

func (a *importsAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := a.svc.List(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ImportList{Items: make([]internalapi.ImportSummary, 0, len(list)), MaxBytes: a.svc.MaxBytes()}
	for _, s := range list {
		out.Items = append(out.Items, apiImportSummary(s))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *importsAPI) create(w http.ResponseWriter, r *http.Request, eid id.ID, name string) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	switch {
	case r.ContentLength < 0:
		writeProblem(w, r, http.StatusLengthRequired, "The upload needs a Content-Length.")
		return
	case r.ContentLength > a.svc.MaxBytes():
		writeProblem(w, r, http.StatusRequestEntityTooLarge, "The file is larger than the import limit.")
		return
	}
	a.files.extendDeadlines(w)
	body := http.MaxBytesReader(w, r.Body, a.svc.MaxBytes())
	p, err := a.svc.Create(r.Context(), sc, actorOf(r), eid, name, body)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, apiImportPreview(p))
}

func (a *importsAPI) get(w http.ResponseWriter, r *http.Request, eid, iid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	p, err := a.svc.Get(r.Context(), sc, eid, iid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiImportPreview(p))
}

func (a *importsAPI) discard(w http.ResponseWriter, r *http.Request, eid, iid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.svc.Discard(r.Context(), sc, actorOf(r), eid, iid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *importsAPI) apply(w http.ResponseWriter, r *http.Request, eid, iid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ImportApplyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	sel := toolimport.Selection{Reason: deref(req.Reason)}
	if req.Findings != nil {
		sel.Findings = *req.Findings
	}
	if req.Hosts != nil {
		for _, h := range *req.Hosts {
			sel.Hosts = append(sel.Hosts, toolimport.HostChoice{Index: h.Index, InScope: h.InScope})
		}
	}
	if req.Acknowledge != nil {
		for _, c := range *req.Acknowledge {
			sel.Acknowledge = append(sel.Acknowledge, string(c))
		}
	}
	res, err := a.svc.Apply(r.Context(), sc, actorOf(r), eid, iid, sel)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	ids := res.FindingIDs
	if ids == nil {
		ids = []id.ID{}
	}
	writeJSON(w, http.StatusOK, internalapi.ImportApplied{FindingIds: ids, ScopeItemsAdded: res.ScopeItemsAdded})
}

// writeError maps import errors to problem responses with fixed texts.
func (a *importsAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *toolimport.FileError
	var se *toolimport.SelectionError
	var ffe *findings.FieldError
	var we *findings.WarningsError
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		writeProblem(w, r, http.StatusRequestEntityTooLarge, "The file is larger than the import limit.")
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusUnprocessableEntity, Code: codeImportInvalid,
			Rows:   []problemRow{{Row: fe.Line, Field: "file", Reason: fe.Reason}},
			Detail: "The file cannot be imported.",
		})
	case errors.Is(err, toolimport.ErrFilename):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "filename", Reason: "invalid",
			Detail: "The file name is not valid.",
		})
	case errors.As(err, &se):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: se.Field, Reason: se.Reason,
			Detail: "The selection is not valid.",
		})
	case errors.As(err, &we):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codePreconditionsUnmet, Warnings: we.Warnings,
			Detail: "Assets raise scope warnings. Acknowledge exactly these warnings and give a reason.",
		})
	case errors.As(err, &ffe):
		// Only the acknowledgement reason reaches here: the findings were
		// validated when the file was read.
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: ffe.Field, Reason: ffe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, toolimport.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The engagement has the maximum number of pending imports.")
	case errors.Is(err, findings.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The engagement would exceed the maximum number of findings.")
	case errors.Is(err, toolimport.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, toolimport.ErrBusy):
		w.Header().Set("Retry-After", strconv.Itoa(importBusyRetry))
		writeProblemCode(w, r, http.StatusServiceUnavailable, codeImportBusy, "Another import is being processed. Try again shortly.")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeProblem(w, r, http.StatusServiceUnavailable, "")
	default:
		a.log.ErrorContext(r.Context(), "import operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func apiImportSummary(s toolimport.Summary) internalapi.ImportSummary {
	return internalapi.ImportSummary{
		Id: s.ID, Tool: internalapi.ImportTool(s.Tool), Filename: s.Filename, FindingCount: s.Findings, HostCount: s.Hosts,
		CreatedBy: internalapi.UserRef{Id: s.CreatedBy.ID, DisplayName: s.CreatedBy.Name}, CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt,
	}
}

func apiImportPreview(p toolimport.Preview) internalapi.ImportPreview {
	out := internalapi.ImportPreview{
		Import: apiImportSummary(p.Summary), SkippedAssets: p.SkippedAssets,
		Findings: make([]internalapi.ImportFinding, 0, len(p.Findings)), Hosts: make([]internalapi.ImportHost, 0, len(p.Hosts)),
	}
	for _, f := range p.Findings {
		af := internalapi.ImportFinding{
			Title: f.Title, Severity: f.Severity, ExtraAssets: f.ExtraAssets, Existing: f.Existing, Selected: f.Selected,
			Assets: make([]internalapi.ImportAsset, 0, len(f.Assets)),
		}
		if f.CVSS != "" {
			af.Cvss = new(f.CVSS)
		}
		if f.Confidence != "" {
			af.Confidence = new(f.Confidence)
		}
		if f.Problem != nil {
			af.Problem = &internalapi.ImportProblem{Field: f.Problem.Field, Reason: f.Problem.Reason}
		}
		for _, as := range f.Assets {
			af.Assets = append(af.Assets, internalapi.ImportAsset{
				Type: internalapi.ScopeItemType(as.Type), Value: as.Value, Ports: as.Ports,
				Coverage: internalapi.ImportAssetCoverage(as.Coverage),
			})
		}
		out.Findings = append(out.Findings, af)
	}
	for _, h := range p.Hosts {
		out.Hosts = append(out.Hosts, internalapi.ImportHost{
			Type: internalapi.ScopeItemType(h.Type), Value: h.Value, Ports: h.Ports,
			Coverage: internalapi.ImportHostCoverage(h.Coverage), Exists: h.Exists,
		})
	}
	return out
}
