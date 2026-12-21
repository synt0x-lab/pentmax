package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/checklist"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// ChecklistAdmin manages checklist templates and the checklists of
// engagements (checklist.Service). Templates are
// organization-wide; checklists take the caller's query scope.
type ChecklistAdmin interface {
	ListTemplates(ctx context.Context) ([]checklist.TemplateSummary, error)
	GetTemplate(ctx context.Context, tid id.ID) (checklist.Template, error)
	CreateTemplate(ctx context.Context, a audit.Actor, in checklist.TemplateInput) (checklist.Template, error)
	UpdateTemplate(ctx context.Context, a audit.Actor, tid id.ID, version uint32, in checklist.TemplateInput) (checklist.Template, error)
	DeleteTemplate(ctx context.Context, a audit.Actor, tid id.ID, version uint32) error
	CopyTemplate(ctx context.Context, a audit.Actor, tid id.ID, name string) (checklist.Template, error)
	ListRuns(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]checklist.Run, error)
	GetRun(ctx context.Context, sc policy.InternalScope, viewer, eid, rid id.ID) (checklist.RunDetail, error)
	CreateRun(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, tid id.ID, name string) (checklist.RunDetail, error)
	DeleteRun(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) error
	UpdateItem(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, iid id.ID, version uint32,
		in checklist.ItemInput) (checklist.RunDetail, error)
}

// noChecklists is used without a database (unit tests): nothing exists.
type noChecklists struct{}

func (noChecklists) ListTemplates(context.Context) ([]checklist.TemplateSummary, error) {
	return nil, nil
}

func (noChecklists) GetTemplate(context.Context, id.ID) (checklist.Template, error) {
	return checklist.Template{}, checklist.ErrNotFound
}

func (noChecklists) CreateTemplate(context.Context, audit.Actor, checklist.TemplateInput) (checklist.Template, error) {
	return checklist.Template{}, checklist.ErrTooMany
}

func (noChecklists) UpdateTemplate(context.Context, audit.Actor, id.ID, uint32, checklist.TemplateInput) (checklist.Template, error) {
	return checklist.Template{}, checklist.ErrNotFound
}

func (noChecklists) DeleteTemplate(context.Context, audit.Actor, id.ID, uint32) error {
	return checklist.ErrNotFound
}

func (noChecklists) CopyTemplate(context.Context, audit.Actor, id.ID, string) (checklist.Template, error) {
	return checklist.Template{}, checklist.ErrNotFound
}

func (noChecklists) ListRuns(context.Context, policy.InternalScope, id.ID) ([]checklist.Run, error) {
	return nil, checklist.ErrNotFound
}

func (noChecklists) GetRun(context.Context, policy.InternalScope, id.ID, id.ID, id.ID) (checklist.RunDetail, error) {
	return checklist.RunDetail{}, checklist.ErrNotFound
}

func (noChecklists) CreateRun(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, string) (checklist.RunDetail, error) {
	return checklist.RunDetail{}, checklist.ErrNotFound
}

func (noChecklists) DeleteRun(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	return checklist.ErrNotFound
}

func (noChecklists) UpdateItem(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, uint32,
	checklist.ItemInput,
) (checklist.RunDetail, error) {
	return checklist.RunDetail{}, checklist.ErrNotFound
}

// checklistsAPI implements the checklist routes. Templates are open to
// internal users, except deleting one (admins, by route policy);
// checklists are limited by the service to the caller's engagements.
type checklistsAPI struct {
	svc ChecklistAdmin
	log *slog.Logger
}

func (a *checklistsAPI) listTemplates(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.ListTemplates(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ChecklistTemplateList{
		Items: make([]internalapi.ChecklistTemplateSummary, 0, len(list)), Example: apiChecklistInput(checklist.Example()),
	}
	for _, t := range list {
		out.Items = append(out.Items, internalapi.ChecklistTemplateSummary{
			Id: t.ID, Name: t.Name, Description: t.Description, ItemCount: t.ItemCount, Version: int64(t.Version),
			CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, Builtin: apiChecklistSource(t),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *checklistsAPI) getTemplate(w http.ResponseWriter, r *http.Request, tid id.ID) {
	t, err := a.svc.GetTemplate(r.Context(), tid)
	a.respondTemplate(w, r, http.StatusOK, t, err)
}

func (a *checklistsAPI) createTemplate(w http.ResponseWriter, r *http.Request) {
	var req internalapi.ChecklistTemplateInput
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.svc.CreateTemplate(r.Context(), actorOf(r), checklistInput(req))
	a.respondTemplate(w, r, http.StatusCreated, t, err)
}

func (a *checklistsAPI) copyTemplate(w http.ResponseWriter, r *http.Request, tid id.ID) {
	var req internalapi.ChecklistTemplateCopyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.svc.CopyTemplate(r.Context(), actorOf(r), tid, deref(req.Name))
	a.respondTemplate(w, r, http.StatusCreated, t, err)
}

func (a *checklistsAPI) updateTemplate(w http.ResponseWriter, r *http.Request, tid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	var req internalapi.ChecklistTemplateInput
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.svc.UpdateTemplate(r.Context(), actorOf(r), tid, version, checklistInput(req))
	a.respondTemplate(w, r, http.StatusOK, t, err)
}

func (a *checklistsAPI) deleteTemplate(w http.ResponseWriter, r *http.Request, tid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	if err := a.svc.DeleteTemplate(r.Context(), actorOf(r), tid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *checklistsAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	runs, err := a.svc.ListRuns(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ChecklistList{Items: make([]internalapi.ChecklistSummary, 0, len(runs))}
	for _, run := range runs {
		out.Items = append(out.Items, apiChecklistSummary(run))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *checklistsAPI) get(w http.ResponseWriter, r *http.Request, eid, rid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	run, err := a.svc.GetRun(r.Context(), sc, sc.UserID, eid, rid)
	a.respondRun(w, r, http.StatusOK, run, err)
}

func (a *checklistsAPI) create(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ChecklistCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	run, err := a.svc.CreateRun(r.Context(), sc, actorOf(r), eid, req.TemplateId, deref(req.Name))
	a.respondRun(w, r, http.StatusCreated, run, err)
}

func (a *checklistsAPI) delete(w http.ResponseWriter, r *http.Request, eid, rid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.svc.DeleteRun(r.Context(), sc, actorOf(r), eid, rid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *checklistsAPI) updateItem(w http.ResponseWriter, r *http.Request, eid, rid, iid id.ID, ifMatch *string) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	var req internalapi.ChecklistItemInput
	if !decodeJSON(w, r, &req) {
		return
	}
	in := checklist.ItemInput{Status: checklist.Status(req.Status), Note: deref(req.Note)}
	if req.FindingIds != nil {
		in.FindingIDs = *req.FindingIds
	}
	run, err := a.svc.UpdateItem(r.Context(), sc, actorOf(r), eid, rid, iid, version, in)
	a.respondRun(w, r, http.StatusOK, run, err)
}

func (a *checklistsAPI) respondTemplate(w http.ResponseWriter, r *http.Request, status int, t checklist.Template, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, t.Version)
	in := apiChecklistInput(checklist.TemplateInput{Content: t.Content})
	writeJSON(w, status, internalapi.ChecklistTemplate{
		Id: t.ID, Name: t.Name, Description: t.Description, Sections: in.Sections, ItemCount: t.ItemCount,
		Version: int64(t.Version), CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
		CreatedBy: apiUserRef(t.CreatedBy), UpdatedBy: apiUserRef(t.UpdatedBy),
		Builtin: apiChecklistSource(t.TemplateSummary),
	})
}

func apiUserRef(r *checklist.Ref) *internalapi.UserRef {
	if r == nil {
		return nil
	}
	return &internalapi.UserRef{Id: r.ID, DisplayName: r.Name}
}

// apiChecklistSource is the source and license of a built-in template.
func apiChecklistSource(t checklist.TemplateSummary) *internalapi.ChecklistTemplateSource {
	if !t.Builtin() || t.Source == nil {
		return nil
	}
	return &internalapi.ChecklistTemplateSource{
		Key: t.BuiltinKey, SourceName: t.Source.Name, SourceVersion: t.Source.Version, SourceUrl: t.Source.URL,
		License: t.Source.License, LicenseUrl: t.Source.LicenseURL,
	}
}

func (a *checklistsAPI) respondRun(w http.ResponseWriter, r *http.Request, status int, run checklist.RunDetail, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	s := apiChecklistSummary(run.Run)
	out := internalapi.Checklist{
		Id: s.Id, Name: s.Name, TemplateId: s.TemplateId, TemplateVersion: s.TemplateVersion, CreatedBy: s.CreatedBy,
		CreatedAt: s.CreatedAt, Counts: s.Counts, Items: make([]internalapi.ChecklistItem, 0, len(run.Items)),
	}
	for _, it := range run.Items {
		item := internalapi.ChecklistItem{
			Id: it.ID, Section: it.Section, Title: it.Title, Ref: it.Ref, Guidance: it.Guidance, GuidanceDoc: it.GuidanceDoc,
			Status: internalapi.ChecklistItemStatus(it.Status), Note: it.Note, UpdatedAt: it.UpdatedAt,
			Version: int64(it.Version), Findings: make([]internalapi.ChecklistFindingRef, 0, len(it.Findings)),
		}
		if it.UpdatedBy != nil {
			item.UpdatedBy = &internalapi.UserRef{Id: it.UpdatedBy.ID, DisplayName: it.UpdatedBy.Name}
		}
		for _, f := range it.Findings {
			item.Findings = append(item.Findings, internalapi.ChecklistFindingRef{
				Id: f.ID, Title: f.Title, Severity: internalapi.Severity(f.Severity),
			})
		}
		out.Items = append(out.Items, item)
	}
	writeJSON(w, status, out)
}

// writeError maps checklist errors to problem responses with fixed texts.
func (a *checklistsAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *checklist.FieldError
	switch {
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, checklist.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, checklist.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The checklist was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, checklist.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The maximum number of checklists is reached.")
	case errors.Is(err, checklist.ErrBuiltin):
		writeProblemCode(w, r, http.StatusConflict, codeTemplateBuiltin,
			"Built-in checklist templates cannot be changed or deleted. Copy the template to get an editable one.")
	case errors.Is(err, checklist.ErrTemplateChanged):
		writeProblemCode(w, r, http.StatusConflict, codeConflict, "The template changed while it was copied. Try again.")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		// The request ended while waiting for a Markdown parse slot.
		writeProblem(w, r, http.StatusServiceUnavailable, "")
	default:
		a.log.ErrorContext(r.Context(), "checklist operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func checklistInput(req internalapi.ChecklistTemplateInput) checklist.TemplateInput {
	in := checklist.TemplateInput{Name: req.Name, Description: deref(req.Description)}
	in.Content.Sections = make([]checklist.Section, 0, len(req.Sections))
	for _, s := range req.Sections {
		sec := checklist.Section{Title: s.Title, Items: make([]checklist.Item, 0, len(s.Items))}
		for _, it := range s.Items {
			sec.Items = append(sec.Items, checklist.Item{Title: it.Title, Ref: deref(it.Ref), Guidance: deref(it.Guidance)})
		}
		in.Content.Sections = append(in.Content.Sections, sec)
	}
	return in
}

func apiChecklistInput(in checklist.TemplateInput) internalapi.ChecklistTemplateInput {
	out := internalapi.ChecklistTemplateInput{Name: in.Name, Sections: make([]internalapi.ChecklistSection, 0, len(in.Content.Sections))}
	if in.Description != "" {
		d := in.Description
		out.Description = &d
	}
	for _, s := range in.Content.Sections {
		sec := internalapi.ChecklistSection{Title: s.Title, Items: make([]internalapi.ChecklistTemplateItem, 0, len(s.Items))}
		for _, it := range s.Items {
			item := internalapi.ChecklistTemplateItem{Title: it.Title}
			if it.Ref != "" {
				ref := it.Ref
				item.Ref = &ref
			}
			if it.Guidance != "" {
				g := it.Guidance
				item.Guidance = &g
			}
			sec.Items = append(sec.Items, item)
		}
		out.Sections = append(out.Sections, sec)
	}
	return out
}

func apiChecklistSummary(run checklist.Run) internalapi.ChecklistSummary {
	return internalapi.ChecklistSummary{
		Id: run.ID, Name: run.Name, TemplateId: run.TemplateID, TemplateVersion: int64(run.TemplateVersion),
		CreatedBy: internalapi.UserRef{Id: run.CreatedBy.ID, DisplayName: run.CreatedBy.Name}, CreatedAt: run.CreatedAt,
		Counts: internalapi.ChecklistCounts{
			Total: run.Counts.Total, Open: run.Counts.Open, Passed: run.Counts.Passed, Finding: run.Counts.Finding,
			NotApplicable: run.Counts.NotApplicable,
		},
	}
}
