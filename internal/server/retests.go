package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/api/portalapi"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/retest"
)

// Codes of retest problems.
const (
	codeRetestOpen       = "retest_open"
	codeRetestState      = "retest_state"
	codeRetestInProgress = "retest_in_progress"
	codeRetestPending    = "retest_pending"
	codeResultsMissing   = "results_missing"
)

// RetestAdmin manages retest rounds (retest.Service). Engagement
// functions take the caller's internal or portal query scope.
type RetestAdmin interface {
	List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]retest.Retest, error)
	Published(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]retest.Published, error)
	Get(ctx context.Context, sc policy.InternalScope, eid, rid id.ID) (retest.Retest, error)
	Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in retest.Input) (retest.Retest, error)
	Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, in retest.Input) (retest.Retest, error)
	Start(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, in retest.StartInput) (retest.Retest, error)
	Decline(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, reason string) (retest.Retest, error)
	Cancel(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, reason string) (retest.Retest, error)
	SetResult(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid id.ID, version uint32,
		in retest.ResultInput) (retest.Finding, error)
	Complete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32) (retest.Retest, error)

	PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]retest.PortalRetest, error)
	PortalRequest(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid id.ID, in retest.Input) (retest.PortalRetest, error)
	PortalWithdraw(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, rid id.ID, version uint32) (retest.PortalRetest, error)
}

// noRetests is used without a database (unit tests): nothing exists.
type noRetests struct{}

func (noRetests) List(context.Context, policy.InternalScope, id.ID) ([]retest.Retest, error) {
	return nil, retest.ErrNotFound
}

func (noRetests) Published(context.Context, policy.InternalScope, id.ID) ([]retest.Published, error) {
	return nil, retest.ErrNotFound
}

func (noRetests) Get(context.Context, policy.InternalScope, id.ID, id.ID) (retest.Retest, error) {
	return retest.Retest{}, retest.ErrNotFound
}

func (noRetests) Create(context.Context, policy.InternalScope, audit.Actor, id.ID, retest.Input) (retest.Retest, error) {
	return retest.Retest{}, retest.ErrNotFound
}

func (noRetests) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, retest.Input) (retest.Retest, error) {
	return retest.Retest{}, retest.ErrNotFound
}

func (noRetests) Start(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, retest.StartInput) (retest.Retest, error) {
	return retest.Retest{}, retest.ErrNotFound
}

func (noRetests) Decline(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, string) (retest.Retest, error) {
	return retest.Retest{}, retest.ErrNotFound
}

func (noRetests) Cancel(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, string) (retest.Retest, error) {
	return retest.Retest{}, retest.ErrNotFound
}

func (noRetests) SetResult(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, uint32,
	retest.ResultInput,
) (retest.Finding, error) {
	return retest.Finding{}, retest.ErrNotFound
}

func (noRetests) Complete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) (retest.Retest, error) {
	return retest.Retest{}, retest.ErrNotFound
}

func (noRetests) PortalList(context.Context, policy.PortalScope, id.ID) ([]retest.PortalRetest, error) {
	return nil, retest.ErrNotFound
}

func (noRetests) PortalRequest(context.Context, policy.PortalScope, audit.Actor, id.ID, retest.Input) (retest.PortalRetest, error) {
	return retest.PortalRetest{}, retest.ErrNotFound
}

func (noRetests) PortalWithdraw(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID, uint32) (retest.PortalRetest, error) {
	return retest.PortalRetest{}, retest.ErrNotFound
}

// retestsAPI implements the retest routes of the internal API, open to
// internal users and limited by the service to engagements within their
// scope. The evidence of results goes through the evidence routes' code.
type retestsAPI struct {
	svc      RetestAdmin
	evidence *evidenceAPI
	log      *slog.Logger
}

func (a *retestsAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := a.svc.List(r.Context(), sc, eid)
	if err != nil {
		writeRetestError(w, r, a.log, err, false)
		return
	}
	published, err := a.svc.Published(r.Context(), sc, eid)
	if err != nil {
		writeRetestError(w, r, a.log, err, false)
		return
	}
	out := internalapi.RetestList{
		Items:             make([]internalapi.RetestSummary, 0, len(list)),
		PublishedFindings: make([]internalapi.PublishedFinding, 0, len(published)),
	}
	for _, t := range list {
		out.Items = append(out.Items, internalapi.RetestSummary{
			Id: t.ID, Number: t.Number, State: internalapi.RetestState(t.State), Note: t.Note,
			RequestedBy: retestRef(t.RequestedBy), RequestedVia: internalapi.RetestSummaryRequestedVia(t.RequestedVia),
			RequestedAt: t.RequestedAt, Started: retestStamp(t.StartedBy, t.StartedAt), Closed: retestStamp(t.ClosedBy, t.ClosedAt),
			CloseReason: t.CloseReason, FindingCount: t.FindingCount, ResultCount: t.ResultCount, Version: int(t.Version),
		})
	}
	for _, p := range published {
		out.PublishedFindings = append(out.PublishedFindings, internalapi.PublishedFinding{
			Id: p.ID, Ref: p.Ref, Title: p.Title, Severity: internalapi.Severity(p.Severity),
			RemediationStatus: internalapi.RemediationStatus(p.RemediationStatus),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *retestsAPI) get(w http.ResponseWriter, r *http.Request, eid, rid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	t, err := a.svc.Get(r.Context(), sc, eid, rid)
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *retestsAPI) create(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.RetestInput
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.svc.Create(r.Context(), sc, actorOf(r), eid, retest.Input{FindingIDs: req.FindingIds, Note: deref(req.Note)})
	a.respond(w, r, http.StatusCreated, t, err)
}

func (a *retestsAPI) update(w http.ResponseWriter, r *http.Request, eid, rid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.RetestInput
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.svc.Update(r.Context(), sc, actorOf(r), eid, rid, version, retest.Input{FindingIDs: req.FindingIds, Note: deref(req.Note)})
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *retestsAPI) start(w http.ResponseWriter, r *http.Request, eid, rid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.RetestStartInput
	if !decodeJSON(w, r, &req) {
		return
	}
	in := retest.StartInput{Reason: deref(req.Reason)}
	if req.Acknowledge != nil {
		in.Acknowledge = *req.Acknowledge
	}
	t, err := a.svc.Start(r.Context(), sc, actorOf(r), eid, rid, version, in)
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *retestsAPI) close(w http.ResponseWriter, r *http.Request, eid, rid id.ID, ifMatch *string, cancel bool) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.RetestCloseInput
	if !decodeJSON(w, r, &req) {
		return
	}
	do := a.svc.Decline
	if cancel {
		do = a.svc.Cancel
	}
	t, err := do(r.Context(), sc, actorOf(r), eid, rid, version, req.Reason)
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *retestsAPI) complete(w http.ResponseWriter, r *http.Request, eid, rid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	t, err := a.svc.Complete(r.Context(), sc, actorOf(r), eid, rid, version)
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *retestsAPI) setResult(w http.ResponseWriter, r *http.Request, eid, rid, fid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.RetestResultInput
	if !decodeJSON(w, r, &req) {
		return
	}
	f, err := a.svc.SetResult(r.Context(), sc, actorOf(r), eid, rid, fid, version,
		retest.ResultInput{Result: string(req.Result), Note: deref(req.Note)})
	if err != nil {
		writeRetestError(w, r, a.log, err, false)
		return
	}
	setETag(w, f.Version)
	writeJSON(w, http.StatusOK, apiRetestFinding(f))
}

func (a *retestsAPI) respond(w http.ResponseWriter, r *http.Request, status int, t retest.Retest, err error) {
	if err != nil {
		writeRetestError(w, r, a.log, err, false)
		return
	}
	setETag(w, t.Version)
	out := internalapi.Retest{
		Id: t.ID, Number: t.Number, State: internalapi.RetestState(t.State), Note: t.Note,
		RequestedBy: retestRef(t.RequestedBy), RequestedVia: internalapi.RetestRequestedVia(t.RequestedVia),
		RequestedAt: t.RequestedAt, Started: retestStamp(t.StartedBy, t.StartedAt), Closed: retestStamp(t.ClosedBy, t.ClosedAt),
		CloseReason: t.CloseReason, FindingCount: t.FindingCount, ResultCount: t.ResultCount, Version: int(t.Version),
		Findings: make([]internalapi.RetestFinding, 0, len(t.Findings)),
	}
	for _, f := range t.Findings {
		out.Findings = append(out.Findings, apiRetestFinding(f))
	}
	writeJSON(w, status, out)
}

func retestRef(r retest.Ref) internalapi.UserRef {
	return internalapi.UserRef{Id: r.ID, DisplayName: r.Name}
}

func retestStamp(by *retest.Ref, at *time.Time) *internalapi.Stamp {
	if by == nil || at == nil {
		return nil
	}
	return &internalapi.Stamp{By: retestRef(*by), At: *at}
}

func apiRetestFinding(f retest.Finding) internalapi.RetestFinding {
	out := internalapi.RetestFinding{
		Id: f.ID, Ref: f.Ref, Title: f.Title, Severity: internalapi.Severity(f.Severity),
		RemediationStatus: internalapi.RemediationStatus(f.RemediationStatus), Note: f.Note,
		Tested: retestStamp(f.TestedBy, f.TestedAt), EvidenceCount: f.Evidence, Version: int(f.Version),
	}
	if f.PrevStatus != "" {
		out.PreviousStatus = new(internalapi.RemediationStatus(f.PrevStatus))
	}
	if f.Result != "" {
		out.Result = new(internalapi.RetestResult(f.Result))
	}
	if f.Note != "" {
		out.Doc = &f.Doc
	}
	return out
}

func (a *retestsAPI) listEvidence(w http.ResponseWriter, r *http.Request, eid, rid, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	items, err := a.evidence.evidence.ListRetestEvidence(r.Context(), sc, eid, rid, fid)
	if err != nil {
		a.evidence.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.evidence.apiList(items))
}

func (a *retestsAPI) uploadEvidence(w http.ResponseWriter, r *http.Request, eid, rid, fid id.ID, name string) {
	a.evidence.receive(w, r, func(sc policy.InternalScope, body io.Reader) (attachments.Evidence, error) {
		return a.evidence.evidence.UploadRetestEvidence(r.Context(), sc, actorOf(r), eid, rid, fid, name, r.ContentLength, body)
	})
}

func (a *retestsAPI) updateEvidence(w http.ResponseWriter, r *http.Request, eid, rid, fid, vid id.ID, ifMatch *string) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	var req internalapi.EvidenceInput
	if !decodeJSON(w, r, &req) {
		return
	}
	e, err := a.evidence.evidence.UpdateRetestEvidence(r.Context(), sc, actorOf(r), eid, rid, fid, vid, version, req.Caption)
	if err != nil {
		a.evidence.writeError(w, r, err)
		return
	}
	setETag(w, e.Version)
	writeJSON(w, http.StatusOK, apiEvidence(e))
}

func (a *retestsAPI) deleteEvidence(w http.ResponseWriter, r *http.Request, eid, rid, fid, vid id.ID, ifMatch *string) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	if err := a.evidence.evidence.DeleteRetestEvidence(r.Context(), sc, actorOf(r), eid, rid, fid, vid, version); err != nil {
		a.evidence.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *retestsAPI) openEvidence(w http.ResponseWriter, r *http.Request, eid, rid, fid, vid id.ID, preview bool) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	d, err := a.evidence.evidence.OpenRetestEvidence(r.Context(), sc, actorOf(r), eid, rid, fid, vid, preview)
	if err != nil {
		a.evidence.writeError(w, r, err)
		return
	}
	if preview {
		a.evidence.servePreview(w, r, d)
		return
	}
	a.evidence.files.send(w, r, d)
}

// writeRetestError maps retest errors to problem responses with fixed
// texts. The portal reports an invalid field in "fields".
func writeRetestError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error, portal bool) {
	if writeFrozen(w, r, err) {
		return
	}
	var ie *retest.InputError
	var lfe *lifecycle.FieldError
	var we *lifecycle.WarningsError
	switch {
	case errors.As(err, &ie):
		p := problem{Status: http.StatusBadRequest, Code: codeInvalidField, Detail: "A field of the request is not valid."}
		if portal {
			p.Fields = []problemField{{Field: ie.Field, Reason: ie.Reason}}
		} else {
			p.Field, p.Reason = ie.Field, ie.Reason
		}
		writeProblemDetails(w, r, p)
	case errors.As(err, &lfe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: lfe.Field, Reason: lfe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.As(err, &we):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codePreconditionsUnmet, Warnings: we.Warnings,
			Detail: "Starting the retest raises warnings. Acknowledge exactly these warnings and give a reason.",
		})
	case errors.Is(err, retest.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, retest.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, retest.ErrRetestOpen):
		writeProblemCode(w, r, http.StatusConflict, codeRetestOpen, "A retest round is already requested or in progress.")
	case errors.Is(err, retest.ErrTooManyRetests):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The engagement has the maximum number of retest rounds.")
	case errors.Is(err, retest.ErrState):
		writeProblemCode(w, r, http.StatusConflict, codeRetestState, "The retest round's state does not allow this.")
	case errors.Is(err, retest.ErrEngagementState):
		writeProblemCode(w, r, http.StatusConflict, codeEngagementState, "The engagement's state does not allow this.")
	case errors.Is(err, retest.ErrNotPublished):
		writeProblemCode(w, r, http.StatusConflict, codeFindingNotPublished, "A finding of the round is no longer published.")
	case errors.Is(err, retest.ErrResultsMissing):
		writeProblemCode(w, r, http.StatusConflict, codeResultsMissing, "Every finding of the round needs a result first.")
	default:
		log.ErrorContext(r.Context(), "retest request failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

// portalRetestsAPI implements the retest routes of the portal API through
// the portal query scope.
type portalRetestsAPI struct {
	svc   RetestAdmin
	reads *portalReadsAPI
	log   *slog.Logger
}

func (a *portalRetestsAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	list, err := a.svc.PortalList(r.Context(), sc, eid)
	if err != nil {
		writeRetestError(w, r, a.log, err, true)
		return
	}
	out := portalapi.PortalRetestList{Items: make([]portalapi.PortalRetest, 0, len(list))}
	for _, t := range list {
		out.Items = append(out.Items, apiPortalRetest(t))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *portalRetestsAPI) request(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	var req portalapi.PortalRetestInput
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.svc.PortalRequest(r.Context(), sc, actorOf(r), eid, retest.Input{FindingIDs: req.FindingIds, Note: deref(req.Note)})
	a.respond(w, r, http.StatusCreated, t, err)
}

func (a *portalRetestsAPI) withdraw(w http.ResponseWriter, r *http.Request, eid, rid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	t, err := a.svc.PortalWithdraw(r.Context(), sc, actorOf(r), eid, rid, version)
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *portalRetestsAPI) respond(w http.ResponseWriter, r *http.Request, status int, t retest.PortalRetest, err error) {
	if err != nil {
		writeRetestError(w, r, a.log, err, true)
		return
	}
	setETag(w, t.Version)
	writeJSON(w, status, apiPortalRetest(t))
}

func apiPortalRetest(t retest.PortalRetest) portalapi.PortalRetest {
	out := portalapi.PortalRetest{
		Id: t.ID, Number: t.Number, State: portalapi.PortalRetestState(t.State), Note: t.Note,
		ByTeam: t.RequestedVia != retest.SurfacePortal, RequestedAt: t.RequestedAt, StartedAt: t.StartedAt,
		ClosedAt: t.ClosedAt, CloseReason: t.CloseReason, Version: int64(t.Version), Withdrawable: t.Withdrawable,
		Findings: make([]portalapi.PortalRetestFinding, 0, len(t.Findings)),
	}
	if !out.ByTeam {
		out.By = new(t.RequestedByName)
	}
	for _, f := range t.Findings {
		pf := portalapi.PortalRetestFinding{Id: f.ID, Ref: f.Ref, Title: f.Title, Severity: portalapi.PortalRetestFindingSeverity(f.Severity)}
		if f.Result != "" {
			pf.Result = new(portalapi.PortalRetestFindingResult(f.Result))
		}
		out.Findings = append(out.Findings, pf)
	}
	return out
}

func (a *internalAPI) ListRetests(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.retests.list(w, r, eid)
}

func (a *internalAPI) CreateRetest(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.retests.create(w, r, eid)
}

func (a *internalAPI) GetRetest(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID) {
	a.retests.get(w, r, eid, rid)
}

func (a *internalAPI) UpdateRetest(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	p internalapi.UpdateRetestParams,
) {
	a.retests.update(w, r, eid, rid, p.IfMatch)
}

func (a *internalAPI) StartRetest(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	p internalapi.StartRetestParams,
) {
	a.retests.start(w, r, eid, rid, p.IfMatch)
}

func (a *internalAPI) DeclineRetest(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	p internalapi.DeclineRetestParams,
) {
	a.retests.close(w, r, eid, rid, p.IfMatch, false)
}

func (a *internalAPI) CancelRetest(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	p internalapi.CancelRetestParams,
) {
	a.retests.close(w, r, eid, rid, p.IfMatch, true)
}

func (a *internalAPI) CompleteRetest(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	p internalapi.CompleteRetestParams,
) {
	a.retests.complete(w, r, eid, rid, p.IfMatch)
}

func (a *internalAPI) SetRetestResult(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	fid internalapi.FindingID, p internalapi.SetRetestResultParams,
) {
	a.retests.setResult(w, r, eid, rid, fid, p.IfMatch)
}

func (a *internalAPI) ListRetestEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	fid internalapi.FindingID,
) {
	a.retests.listEvidence(w, r, eid, rid, fid)
}

func (a *internalAPI) UploadRetestEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	fid internalapi.FindingID, p internalapi.UploadRetestEvidenceParams,
) {
	a.retests.uploadEvidence(w, r, eid, rid, fid, p.Filename)
}

func (a *internalAPI) UpdateRetestEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	fid internalapi.FindingID, vid internalapi.EvidenceID, p internalapi.UpdateRetestEvidenceParams,
) {
	a.retests.updateEvidence(w, r, eid, rid, fid, vid, p.IfMatch)
}

func (a *internalAPI) DeleteRetestEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	fid internalapi.FindingID, vid internalapi.EvidenceID, p internalapi.DeleteRetestEvidenceParams,
) {
	a.retests.deleteEvidence(w, r, eid, rid, fid, vid, p.IfMatch)
}

func (a *internalAPI) DownloadRetestEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, rid internalapi.RetestID,
	fid internalapi.FindingID, vid internalapi.EvidenceID,
) {
	a.retests.openEvidence(w, r, eid, rid, fid, vid, false)
}

func (a *internalAPI) GetRetestEvidencePreview(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.RetestID, fid internalapi.FindingID, vid internalapi.EvidenceID,
) {
	a.retests.openEvidence(w, r, eid, rid, fid, vid, true)
}

func (a *portalAPI) ListPortalRetests(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID) {
	a.retests.list(w, r, eid)
}

func (a *portalAPI) RequestPortalRetest(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID) {
	a.retests.request(w, r, eid)
}

func (a *portalAPI) WithdrawPortalRetest(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID, rid portalapi.RetestID,
	p portalapi.WithdrawPortalRetestParams,
) {
	a.retests.withdraw(w, r, eid, rid, p.IfMatch)
}
