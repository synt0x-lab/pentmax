package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// ScopeAdmin manages the scope items of engagements (scope.Service). Every
// method takes the caller's query scope.
type ScopeAdmin interface {
	List(ctx context.Context, sc policy.InternalScope, eid id.ID) (scope.List, error)
	Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in scope.Input) (scope.Item, error)
	Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, sid id.ID, version uint32, in scope.Input) (scope.Item, error)
	Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, sid id.ID, version uint32) error
	Import(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, csv string, dryRun bool) (scope.ImportResult, error)
}

// noScope is used without a database (unit tests): no engagements exist.
type noScope struct{}

func (noScope) List(context.Context, policy.InternalScope, id.ID) (scope.List, error) {
	return scope.List{}, scope.ErrNotFound
}

func (noScope) Create(context.Context, policy.InternalScope, audit.Actor, id.ID, scope.Input) (scope.Item, error) {
	return scope.Item{}, scope.ErrNotFound
}

func (noScope) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, scope.Input) (scope.Item, error) {
	return scope.Item{}, scope.ErrNotFound
}

func (noScope) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return scope.ErrNotFound
}

func (noScope) Import(context.Context, policy.InternalScope, audit.Actor, id.ID, string, bool) (scope.ImportResult, error) {
	return scope.ImportResult{}, scope.ErrNotFound
}

// scopeAPI implements /engagements/{id}/scope. Every route is open to
// internal users; the service limits them to engagements within their
// scope, so admins and the engagement's team may read and change its scope.
type scopeAPI struct {
	scope ScopeAdmin
	log   *slog.Logger
}

func (a *scopeAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	l, err := a.scope.List(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ScopeList{Items: make([]internalapi.ScopeItem, 0, len(l.Items)), Warnings: apiWarnings(l.Warnings)}
	for _, it := range l.Items {
		out.Items = append(out.Items, apiScopeItem(it))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *scopeAPI) create(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ScopeItemInput
	if !decodeJSON(w, r, &req) {
		return
	}
	it, err := a.scope.Create(r.Context(), sc, actorOf(r), eid, scopeInput(req))
	a.respond(w, r, http.StatusCreated, it, err)
}

func (a *scopeAPI) update(w http.ResponseWriter, r *http.Request, eid, sid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ScopeItemInput
	if !decodeJSON(w, r, &req) {
		return
	}
	it, err := a.scope.Update(r.Context(), sc, actorOf(r), eid, sid, version, scopeInput(req))
	a.respond(w, r, http.StatusOK, it, err)
}

func (a *scopeAPI) delete(w http.ResponseWriter, r *http.Request, eid, sid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.scope.Delete(r.Context(), sc, actorOf(r), eid, sid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *scopeAPI) importItems(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ScopeImportRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := a.scope.Import(r.Context(), sc, actorOf(r), eid, req.Csv, req.DryRun != nil && *req.DryRun)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ScopeImportResult{
		Applied: res.Applied, Rows: make([]internalapi.ScopeImportRow, 0, len(res.Rows)), Warnings: apiWarnings(res.Warnings),
	}
	for _, row := range res.Rows {
		out.Rows = append(out.Rows, internalapi.ScopeImportRow{
			Row: row.Row, Type: internalapi.ScopeItemType(row.Target.Type), Value: row.Target.Value,
			Ports: row.Target.Ports.String(), InScope: row.InScope, Notes: row.Notes, Normalized: row.Normalized,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *scopeAPI) respond(w http.ResponseWriter, r *http.Request, status int, it scope.Item, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, it.Version)
	writeJSON(w, status, apiScopeItem(it))
}

// writeError maps scope errors to problem responses with fixed texts.
func (a *scopeAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *scope.FieldError
	var ie *scope.ImportError
	switch {
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.As(err, &ie):
		rows := make([]problemRow, 0, len(ie.Rows))
		for _, re := range ie.Rows {
			rows = append(rows, problemRow{Row: re.Row, Field: re.Field, Reason: re.Reason})
		}
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidRows, Rows: rows,
			Detail: "Some lines of the file are not valid; nothing was imported.",
		})
	case errors.Is(err, scope.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, scope.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, scope.ErrDuplicate):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codeDuplicate, Field: "value",
			Detail: "The engagement already has this target, in or out of scope.",
		})
	case errors.Is(err, scope.ErrScopeFull):
		writeProblemCode(w, r, http.StatusConflict, codeScopeFull, "The scope list of this engagement is full.")
	default:
		a.log.ErrorContext(r.Context(), "scope administration failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func scopeInput(req internalapi.ScopeItemInput) scope.Input {
	return scope.Input{
		Type: string(req.Type), Value: req.Value, Ports: deref(req.Ports), InScope: req.InScope, Notes: deref(req.Notes),
	}
}

func apiScopeItem(it scope.Item) internalapi.ScopeItem {
	return internalapi.ScopeItem{
		Id: it.ID, Type: internalapi.ScopeItemType(it.Type), Value: it.Value, Ports: it.Ports, InScope: it.InScope,
		Notes: it.Notes, Version: int(it.Version), CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
	}
}

func apiWarnings(ws []scope.Warning) []internalapi.ScopeWarning {
	out := make([]internalapi.ScopeWarning, 0, len(ws))
	for _, w := range ws {
		out = append(out, internalapi.ScopeWarning{
			Code: internalapi.ScopeWarningCode(w.Code), InScope: apiRef(w.InScope), OutOfScope: apiRef(w.OutOfScope),
		})
	}
	return out
}

func apiRef(r scope.Ref) internalapi.ScopeRef {
	var out internalapi.ScopeRef
	if !r.ID.IsZero() {
		rid := r.ID
		out.Id = &rid
	}
	if r.Row > 0 {
		row := r.Row
		out.Row = &row
	}
	return out
}
