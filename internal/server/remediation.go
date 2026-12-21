package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/api/portalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/remediation"
)

// RemediationAdmin manages the remediation status of findings
// (remediation.Service). Engagement functions take the caller's
// internal or portal query scope.
type RemediationAdmin interface {
	Get(ctx context.Context, sc policy.InternalScope, eid, fid id.ID) (remediation.Remediation, error)
	Change(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, version uint32,
		in remediation.Input) (remediation.Remediation, error)

	PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]remediation.PortalFinding, error)
	PortalGet(ctx context.Context, sc policy.PortalScope, eid, fid id.ID) (remediation.PortalFinding, error)
	PortalChange(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, fid id.ID, version uint32,
		in remediation.Input) (remediation.PortalFinding, error)
}

// noRemediation is used without a database (unit tests): nothing exists.
type noRemediation struct{}

func (noRemediation) Get(context.Context, policy.InternalScope, id.ID, id.ID) (remediation.Remediation, error) {
	return remediation.Remediation{}, remediation.ErrNotFound
}

func (noRemediation) Change(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32,
	remediation.Input,
) (remediation.Remediation, error) {
	return remediation.Remediation{}, remediation.ErrNotFound
}

func (noRemediation) PortalList(context.Context, policy.PortalScope, id.ID) ([]remediation.PortalFinding, error) {
	return nil, remediation.ErrNotFound
}

func (noRemediation) PortalGet(context.Context, policy.PortalScope, id.ID, id.ID) (remediation.PortalFinding, error) {
	return remediation.PortalFinding{}, remediation.ErrNotFound
}

func (noRemediation) PortalChange(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID, uint32,
	remediation.Input,
) (remediation.PortalFinding, error) {
	return remediation.PortalFinding{}, remediation.ErrNotFound
}

// remediationAPI implements the remediation routes of the internal API,
// open to internal users and limited by the service to engagements within
// their scope.
type remediationAPI struct {
	svc RemediationAdmin
	log *slog.Logger
}

func (a *remediationAPI) get(w http.ResponseWriter, r *http.Request, eid, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	m, err := a.svc.Get(r.Context(), sc, eid, fid)
	a.respond(w, r, m, err)
}

func (a *remediationAPI) change(w http.ResponseWriter, r *http.Request, eid, fid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.RemediationInput
	if !decodeJSON(w, r, &req) {
		return
	}
	m, err := a.svc.Change(r.Context(), sc, actorOf(r), eid, fid, version,
		remediation.Input{Status: string(req.Status), Note: deref(req.Note)})
	a.respond(w, r, m, err)
}

func (a *remediationAPI) respond(w http.ResponseWriter, r *http.Request, m remediation.Remediation, err error) {
	if err != nil {
		writeRemediationError(w, r, a.log, err, false)
		return
	}
	setETag(w, m.Version)
	out := internalapi.Remediation{
		FindingId: m.FindingID, Status: internalapi.RemediationStatus(m.Status), Version: int(m.Version),
		Published: m.Published, Writable: m.Writable, Events: make([]internalapi.RemediationEvent, 0, len(m.Events)),
	}
	for _, e := range m.Events {
		out.Events = append(out.Events, internalapi.RemediationEvent{
			Id: e.ID, From: internalapi.RemediationStatus(e.From), To: internalapi.RemediationStatus(e.To), Note: e.Note,
			Surface: internalapi.RemediationEventSurface(e.Surface), CreatedAt: e.CreatedAt,
			Actor: internalapi.UserRef{Id: e.ActorID, DisplayName: e.ActorName},
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// writeRemediationError maps remediation errors to problem responses with
// fixed texts. The portal reports an invalid field in "fields", which its
// problem schema has (the internal one has "field" and "reason").
func writeRemediationError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error, portal bool) {
	var ie *remediation.InputError
	switch {
	case errors.As(err, &ie):
		p := problem{Status: http.StatusBadRequest, Code: codeInvalidField, Detail: "A field of the request is not valid."}
		if portal {
			p.Fields = []problemField{{Field: ie.Field, Reason: ie.Reason}}
		} else {
			p.Field, p.Reason = ie.Field, ie.Reason
		}
		writeProblemDetails(w, r, p)
	case errors.Is(err, remediation.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, remediation.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, remediation.ErrNotPublished):
		writeProblemCode(w, r, http.StatusConflict, codeFindingNotPublished,
			"No published report contains this finding, so the client does not see it.")
	case errors.Is(err, remediation.ErrEngagementState):
		writeProblemCode(w, r, http.StatusConflict, codeEngagementState,
			"The engagement is closed or cancelled. The remediation status no longer changes.")
	case errors.Is(err, remediation.ErrRetestPending):
		writeProblemCode(w, r, http.StatusConflict, codeRetestPending,
			"The finding is being retested. Its status changes when the retest round ends.")
	case errors.Is(err, remediation.ErrTooManyEvents):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The remediation history has the maximum number of entries.")
	default:
		log.ErrorContext(r.Context(), "remediation request failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

// portalRemediationAPI implements the finding routes of the portal API,
// through the portal query scope: published findings only, as the report
// shows them, and changes of their remediation.
type portalRemediationAPI struct {
	svc   RemediationAdmin
	reads *portalReadsAPI
	log   *slog.Logger
}

func (a *portalRemediationAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	list, err := a.svc.PortalList(r.Context(), sc, eid)
	if err != nil {
		writeRemediationError(w, r, a.log, err, true)
		return
	}
	out := portalapi.PortalFindingList{Findings: make([]portalapi.PortalFindingSummary, 0, len(list))}
	for _, f := range list {
		out.Findings = append(out.Findings, portalapi.PortalFindingSummary{
			Id: f.ID, Ref: f.Ref, Title: f.Title, Severity: portalapi.PortalFindingSummarySeverity(f.Severity),
			ReportNumber: f.ReportNumber, RemediationStatus: portalapi.PortalRemediationStatus(f.Status),
			Version: int64(f.Version), Writable: f.Writable,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *portalRemediationAPI) get(w http.ResponseWriter, r *http.Request, eid, fid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	f, err := a.svc.PortalGet(r.Context(), sc, eid, fid)
	a.respond(w, r, f, err)
}

func (a *portalRemediationAPI) change(w http.ResponseWriter, r *http.Request, eid, fid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	var req portalapi.PortalRemediationInput
	if !decodeJSON(w, r, &req) {
		return
	}
	f, err := a.svc.PortalChange(r.Context(), sc, actorOf(r), eid, fid, version,
		remediation.Input{Status: string(req.Status), Note: deref(req.Note)})
	a.respond(w, r, f, err)
}

func (a *portalRemediationAPI) respond(w http.ResponseWriter, r *http.Request, f remediation.PortalFinding, err error) {
	if err != nil {
		writeRemediationError(w, r, a.log, err, true)
		return
	}
	setETag(w, f.Version)
	out := portalapi.PortalFinding{
		Id: f.ID, Ref: f.Ref, Title: f.Title, Severity: portalapi.PortalFindingSeverity(f.Severity),
		ReportNumber: f.ReportNumber, RemediationStatus: portalapi.PortalRemediationStatus(f.Status),
		Version: int64(f.Version), Writable: f.Writable, Events: make([]portalapi.PortalRemediationEvent, 0, len(f.Events)),
	}
	for _, e := range f.Events {
		ev := portalapi.PortalRemediationEvent{
			Id: e.ID, From: portalapi.PortalRemediationStatus(e.From), To: portalapi.PortalRemediationStatus(e.To),
			Note: e.Note, ByTeam: e.Surface != remediation.SurfacePortal, CreatedAt: e.CreatedAt,
		}
		if !ev.ByTeam {
			name := e.ActorName
			ev.By = &name
		}
		out.Events = append(out.Events, ev)
	}
	writeJSON(w, http.StatusOK, out)
}
