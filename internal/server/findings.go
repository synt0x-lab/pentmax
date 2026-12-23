package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// maxAcknowledge bounds the acknowledged warnings of a request (the spec's
// maxItems): two per asset at most.
const maxAcknowledge = 2 * findings.MaxAssets

// maxStatusAcknowledge bounds the acknowledged warnings of a status change
// (the spec's maxItems): one per asset and the translation.
const maxStatusAcknowledge = findings.MaxAssets + 1

// reasonUnknownTemplate: a finding is to be copied from a template that
// does not exist.
const reasonUnknownTemplate = "unknown_template"

// Codes of finding status and comment problems.
const (
	codeFindingLocked       = "finding_locked"
	codeInvalidStatusChange = "invalid_status_change"
	codeApproverIsEditor    = "approver_is_editor"
	codeNotCommentAuthor    = "not_comment_author"
	// Remediation.
	codeFindingPublished    = "finding_published"
	codeFindingNotPublished = "finding_not_published"
)

const findingLockedDetail = "The finding is in review or final. Return or reopen it to change it."

// FindingsAdmin manages findings (findings.Service).
// Every method takes the caller's query scope.
type FindingsAdmin interface {
	List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]findings.Summary, error)
	Get(ctx context.Context, sc policy.InternalScope, eid, fid id.ID) (findings.Finding, error)
	Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in findings.Input) (findings.Finding, error)
	Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, version uint32, in findings.Input) (findings.Finding, error)
	Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, version uint32) error
	CreateFromTemplate(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, tid id.ID) (findings.Finding, error)
	ChangeStatus(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, version uint32,
		in findings.StatusInput) (findings.Finding, error)
	ListComments(ctx context.Context, sc policy.InternalScope, eid, fid id.ID) ([]findings.Comment, error)
	AddComment(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, body string) (findings.Comment, error)
	DeleteComment(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, cid id.ID) error
}

// noFindings is used without a database (unit tests): no engagements exist.
type noFindings struct{}

func (noFindings) List(context.Context, policy.InternalScope, id.ID) ([]findings.Summary, error) {
	return nil, findings.ErrNotFound
}

func (noFindings) Get(context.Context, policy.InternalScope, id.ID, id.ID) (findings.Finding, error) {
	return findings.Finding{}, findings.ErrNotFound
}

func (noFindings) Create(context.Context, policy.InternalScope, audit.Actor, id.ID, findings.Input) (findings.Finding, error) {
	return findings.Finding{}, findings.ErrNotFound
}

func (noFindings) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, findings.Input) (findings.Finding, error) {
	return findings.Finding{}, findings.ErrNotFound
}

func (noFindings) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return findings.ErrNotFound
}

func (noFindings) CreateFromTemplate(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (findings.Finding, error) {
	return findings.Finding{}, findings.ErrNotFound
}

func (noFindings) ChangeStatus(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, findings.StatusInput) (findings.Finding, error) {
	return findings.Finding{}, findings.ErrNotFound
}

func (noFindings) ListComments(context.Context, policy.InternalScope, id.ID, id.ID) ([]findings.Comment, error) {
	return nil, findings.ErrNotFound
}

func (noFindings) AddComment(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, string) (findings.Comment, error) {
	return findings.Comment{}, findings.ErrNotFound
}

func (noFindings) DeleteComment(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID) error {
	return findings.ErrNotFound
}

// findingsAPI implements the finding routes and the Markdown preview. Every
// finding route is open to internal users; the service limits them to
// engagements within their scope.
type findingsAPI struct {
	findings FindingsAdmin
	// settings tell the finding list whether review is required.
	settings SettingsAdmin
	// cvssDefault is findings.cvss_default, sent with the finding list.
	cvssDefault string
	log         *slog.Logger
}

func (a *findingsAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	items, err := a.findings.List(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	st, err := a.settings.Get(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.FindingList{
		Items:              make([]internalapi.FindingSummary, 0, len(items)),
		CvssDefaultVersion: internalapi.CVSSVersion(a.cvssDefault),
		ReviewRequired:     st.ReviewRequired,
	}
	for _, it := range items {
		out.Items = append(out.Items, apiFindingSummary(it))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *findingsAPI) get(w http.ResponseWriter, r *http.Request, eid, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	f, err := a.findings.Get(r.Context(), sc, eid, fid)
	a.respond(w, r, http.StatusOK, f, err)
}

func (a *findingsAPI) create(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	in, ok := decodeFinding(w, r)
	if !ok {
		return
	}
	f, err := a.findings.Create(r.Context(), sc, actorOf(r), eid, in)
	a.respond(w, r, http.StatusCreated, f, err)
}

// createFromTemplate adds a finding as a copy of a library template.
func (a *findingsAPI) createFromTemplate(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.FromTemplateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	f, err := a.findings.CreateFromTemplate(r.Context(), sc, actorOf(r), eid, req.TemplateId)
	a.respond(w, r, http.StatusCreated, f, err)
}

func (a *findingsAPI) update(w http.ResponseWriter, r *http.Request, eid, fid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	in, ok := decodeFinding(w, r)
	if !ok {
		return
	}
	f, err := a.findings.Update(r.Context(), sc, actorOf(r), eid, fid, version, in)
	a.respond(w, r, http.StatusOK, f, err)
}

func (a *findingsAPI) delete(w http.ResponseWriter, r *http.Request, eid, fid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.findings.Delete(r.Context(), sc, actorOf(r), eid, fid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// changeStatus submits, approves, finalizes, returns or reopens a finding.
func (a *findingsAPI) changeStatus(w http.ResponseWriter, r *http.Request, eid, fid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.FindingStatusRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !slices.Contains(findings.Actions, findings.Action(req.Action)) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	in := findings.StatusInput{Action: string(req.Action), Reason: deref(req.Reason)}
	if req.Acknowledge != nil {
		if len(*req.Acknowledge) > maxStatusAcknowledge {
			writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
			return
		}
		in.Acknowledge = *req.Acknowledge
	}
	f, err := a.findings.ChangeStatus(r.Context(), sc, actorOf(r), eid, fid, version, in)
	a.respond(w, r, http.StatusOK, f, err)
}

func (a *findingsAPI) listComments(w http.ResponseWriter, r *http.Request, eid, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	items, err := a.findings.ListComments(r.Context(), sc, eid, fid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.CommentList{Items: make([]internalapi.Comment, 0, len(items))}
	for _, c := range items {
		out.Items = append(out.Items, apiComment(c))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *findingsAPI) addComment(w http.ResponseWriter, r *http.Request, eid, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.CommentInput
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Body == "" {
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "body", Reason: findings.ReasonRequired,
			Detail: "A field of the request is not valid.",
		})
		return
	}
	c, err := a.findings.AddComment(r.Context(), sc, actorOf(r), eid, fid, req.Body)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, apiComment(c))
}

func (a *findingsAPI) deleteComment(w http.ResponseWriter, r *http.Request, eid, fid, cid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.findings.DeleteComment(r.Context(), sc, actorOf(r), eid, fid, cid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func apiComment(c findings.Comment) internalapi.Comment {
	return internalapi.Comment{
		Id: c.ID, Body: c.Body, Doc: c.Doc, CreatedAt: c.CreatedAt,
		Author: internalapi.UserRef{Id: c.Author.ID, DisplayName: c.Author.Name},
	}
}

// preview parses Markdown for the editor. It stores and audits nothing; the
// parse is bounded like the stored ones: one at a time per user, at most
// markdown.MaxConcurrent in all.
func (a *findingsAPI) preview(w http.ResponseWriter, r *http.Request) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.MarkdownPreviewRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.Markdown, 0, findings.MaxMarkdown) {
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "markdown", Reason: findings.ReasonTooLong,
			Detail: "A field of the request is not valid.",
		})
		return
	}
	doc, err := markdown.ParseFor(r.Context(), sc.UserID.String(), req.Markdown)
	if err != nil {
		// The request ended while waiting for a parse slot.
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

// scoreCVSS scores a vector for the calculator. It stores and audits
// nothing; findings are scored again when they are saved.
func (a *findingsAPI) scoreCVSS(w http.ResponseWriter, r *http.Request) {
	if _, ok := scopeOf(w, r); !ok {
		return
	}
	var req internalapi.CVSSScoreRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	s, err := cvss.Parse(req.Vector)
	if err != nil {
		var e *cvss.Error
		if !errors.As(err, &e) {
			a.writeError(w, r, err)
			return
		}
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "vector", Reason: e.Reason,
			Detail: "A field of the request is not valid.",
		})
		return
	}
	writeJSON(w, http.StatusOK, apiCVSS(s))
}

func apiCVSS(s cvss.Score) internalapi.CVSSScore {
	return internalapi.CVSSScore{
		Version: internalapi.CVSSVersion(s.Version), Vector: s.Vector,
		Score: float32(s.Tenths) / 10, BaseScore: float32(s.BaseTenths) / 10,
		Kind: string(s.Kind), Rating: internalapi.CVSSScoreRating(s.Rating),
	}
}

func apiCVSSOrNil(s *cvss.Score) *internalapi.CVSSScore {
	if s == nil {
		return nil
	}
	out := apiCVSS(*s)
	return &out
}

func (a *findingsAPI) respond(w http.ResponseWriter, r *http.Request, status int, f findings.Finding, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, f.Version)
	writeJSON(w, status, apiFinding(f))
}

// writeError maps finding errors to problem responses with fixed texts.
func (a *findingsAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *findings.FieldError
	var we *findings.WarningsError
	switch {
	case errors.As(err, &we):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codePreconditionsUnmet, Warnings: we.Warnings,
			Detail: "The change raises warnings. Acknowledge exactly these warnings and give a reason.",
		})
	case errors.Is(err, findings.ErrLocked):
		writeProblemCode(w, r, http.StatusConflict, codeFindingLocked, findingLockedDetail)
	case errors.Is(err, findings.ErrPublished):
		writeProblemCode(w, r, http.StatusConflict, codeFindingPublished,
			"A published report contains this finding. Withdraw the report first.")
	case errors.Is(err, findings.ErrInvalidStatusChange):
		writeProblemCode(w, r, http.StatusConflict, codeInvalidStatusChange,
			"This action does not apply to the finding's status or to the review setting.")
	case errors.Is(err, findings.ErrApproverIsEditor):
		writeProblemCode(w, r, http.StatusConflict, codeApproverIsEditor,
			"You changed this finding, so you cannot approve it. Another user must review it.")
	case errors.Is(err, findings.ErrTooManyComments):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The finding has the maximum number of comments.")
	case errors.Is(err, findings.ErrTooManyEngagementComments):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The engagement has the maximum number of comments.")
	case errors.Is(err, findings.ErrCommentNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, findings.ErrNotCommentAuthor):
		writeProblemCode(w, r, http.StatusForbidden, codeNotCommentAuthor, "Only the author or an admin deletes a comment.")
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, findings.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, findings.ErrTemplateNotFound):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "template_id", Reason: reasonUnknownTemplate,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, findings.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, findings.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The engagement has the maximum number of findings.")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		// The request ended while waiting for a Markdown parse slot; nothing
		// was stored.
		writeProblem(w, r, http.StatusServiceUnavailable, "")
	default:
		a.log.ErrorContext(r.Context(), "finding operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func decodeFinding(w http.ResponseWriter, r *http.Request) (findings.Input, bool) {
	var req internalapi.FindingInput
	if !decodeJSON(w, r, &req) {
		return findings.Input{}, false
	}
	in := findings.Input{
		Title: req.Title, CVSS: deref(req.Cvss), SeverityReason: deref(req.SeverityReason), CWE: req.Cwe,
		Description: deref(req.Description), Impact: deref(req.Impact),
		Recommendation: deref(req.Recommendation), References: deref(req.References), Reason: deref(req.Reason),
		TranslationNeeded: req.TranslationNeeded,
	}
	if req.Severity != nil {
		in.Severity = string(*req.Severity)
	}
	if req.Acknowledge != nil {
		if len(*req.Acknowledge) > maxAcknowledge {
			writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
			return findings.Input{}, false
		}
		in.Acknowledge = *req.Acknowledge
	}
	if req.Assets != nil {
		for _, as := range *req.Assets {
			in.Assets = append(in.Assets, findings.AssetInput{Type: string(as.Type), Value: as.Value, Ports: deref(as.Ports)})
		}
	}
	return in, true
}

func apiFindingSummary(it findings.Summary) internalapi.FindingSummary {
	return internalapi.FindingSummary{
		Id: it.ID, Title: it.Title, Severity: internalapi.Severity(it.Severity),
		SeveritySource: internalapi.SeveritySource(it.Source), Cvss: apiCVSSOrNil(it.CVSS), Cwe: apiCWE(it.CWE), AssetCount: it.AssetCount,
		TranslationNeeded: it.TranslationNeeded, Status: internalapi.FindingStatus(it.Status), Approved: it.Approved,
		RemediationStatus: internalapi.RemediationStatus(it.RemediationStatus),
		CommentCount:      it.CommentCount, Version: int(it.Version), CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
	}
}

func apiStamp(s *findings.Stamp) *internalapi.Stamp {
	if s == nil {
		return nil
	}
	return &internalapi.Stamp{At: s.At, By: internalapi.UserRef{Id: s.By.ID, DisplayName: s.By.Name}}
}

func apiFinding(f findings.Finding) internalapi.Finding {
	assets := make([]internalapi.FindingAsset, 0, len(f.Assets))
	for _, as := range f.Assets {
		assets = append(assets, internalapi.FindingAsset{
			Type: internalapi.ScopeItemType(as.Type), Value: as.Value, Ports: as.Ports,
			Coverage: internalapi.FindingAssetCoverage(as.Coverage), Acknowledged: as.Acknowledged,
		})
	}
	var tpl *internalapi.TemplateCopy
	if f.Template != nil {
		tpl = &internalapi.TemplateCopy{Id: f.Template.ID, Version: int(f.Template.Version), Locale: f.Template.Locale}
	}
	editors := make([]internalapi.UserRef, 0, len(f.Editors))
	for _, e := range f.Editors {
		editors = append(editors, internalapi.UserRef{Id: e.ID, DisplayName: e.Name})
	}
	var importKey *string
	if f.ImportKey != "" {
		importKey = &f.ImportKey
	}
	return internalapi.Finding{
		Template: tpl, TranslationNeeded: f.TranslationNeeded, ImportKey: importKey, Vulnatrix: apiFindingVulnatrix(f.Vulnatrix),
		Status: internalapi.FindingStatus(f.Status), Approved: f.Approved, CommentCount: f.CommentCount,
		RemediationStatus: internalapi.RemediationStatus(f.RemediationStatus),
		Submitted:         apiStamp(f.Submitted), Finalized: apiStamp(f.Finalized), Editors: editors,
		Id: f.ID, Title: f.Title, Severity: internalapi.Severity(f.Severity),
		SeveritySource: internalapi.SeveritySource(f.Source), SeverityReason: f.SeverityReason, Cvss: apiCVSSOrNil(f.CVSS), Cwe: apiCWE(f.CWE),
		AssetCount: f.AssetCount, Version: int(f.Version), CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt,
		Description: f.Description, Impact: f.Impact, Recommendation: f.Recommendation, References: f.References,
		Docs: internalapi.FindingDocs{
			Description: f.Docs.Description, Impact: f.Docs.Impact,
			Recommendation: f.Docs.Recommendation, References: f.Docs.References,
		},
		Assets:    assets,
		CreatedBy: internalapi.UserRef{Id: f.CreatedBy.ID, DisplayName: f.CreatedBy.Name},
		UpdatedBy: internalapi.UserRef{Id: f.UpdatedBy.ID, DisplayName: f.UpdatedBy.Name},
	}
}
