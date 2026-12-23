package server

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/api/portalapi"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/reports"
)

// Problem codes of report versions.
const (
	codeReportFinal         = "report_final"
	codeReportNotReady      = "report_not_ready"
	codeReportsBusy         = "reports_busy"
	codeApproverIsRequester = "approver_is_requester"
	codeReportLocaleLocked  = "report_locale_locked"
	codeReportNotFinal      = "report_not_final"
	codeReportPublished     = "report_published"
	codeReportNotPublished  = "report_not_published"
	// codeOriginalNotPublished and codeRetestReportsPublished keep a
	// published retest report and its original together.
	codeOriginalNotPublished   = "original_not_published"
	codeRetestReportsPublished = "retest_reports_published"
)

// maxReportAcknowledge bounds the acknowledged warnings of a finalization
// (the spec's maxItems): one per warning code a version can raise
// (TestReportAcknowledgeLimitCoversEveryWarning).
const maxReportAcknowledge = 6

// ReportAdmin manages report summaries and versions (reports.Service). Every method takes the caller's query scope.
type ReportAdmin interface {
	GetSummary(ctx context.Context, sc policy.InternalScope, eid id.ID) (reports.Summary, error)
	PutSummary(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32, body string) (reports.Summary, error)
	List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]reports.Version, error)
	Get(ctx context.Context, sc policy.InternalScope, eid, rid id.ID) (reports.Version, error)
	Generate(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in reports.GenerateInput) (reports.Version, error)
	Finalize(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32,
		in reports.FinalizeInput) (reports.Version, error)
	Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) error
	Open(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) (*attachments.Download, error)
	OpenDOCX(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) (*attachments.Download, error)
	RendererAvailable() bool
	// Delivery.
	Publish(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) (reports.Version, error)
	Withdraw(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, reason string) (reports.Version, error)
	Downloads(ctx context.Context, sc policy.InternalScope, eid, rid id.ID) ([]reports.Download, error)
	PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]reports.Published, error)
	PortalOpen(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, rid id.ID) (*attachments.Download, error)
	PortalOpenDOCX(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, rid id.ID) (*attachments.Download, error)
}

// noReports is used without a database (unit tests): no engagements exist.
type noReports struct{}

func (noReports) GetSummary(context.Context, policy.InternalScope, id.ID) (reports.Summary, error) {
	return reports.Summary{}, reports.ErrNotFound
}

func (noReports) PutSummary(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, string) (reports.Summary, error) {
	return reports.Summary{}, reports.ErrNotFound
}

func (noReports) List(context.Context, policy.InternalScope, id.ID) ([]reports.Version, error) {
	return nil, reports.ErrNotFound
}

func (noReports) Get(context.Context, policy.InternalScope, id.ID, id.ID) (reports.Version, error) {
	return reports.Version{}, reports.ErrNotFound
}

func (noReports) Generate(context.Context, policy.InternalScope, audit.Actor, id.ID, reports.GenerateInput) (reports.Version, error) {
	return reports.Version{}, reports.ErrNotFound
}

func (noReports) Finalize(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, reports.FinalizeInput) (reports.Version, error) {
	return reports.Version{}, reports.ErrNotFound
}

func (noReports) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	return reports.ErrNotFound
}

func (noReports) Open(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (*attachments.Download, error) {
	return nil, reports.ErrNotFound
}

func (noReports) OpenDOCX(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (*attachments.Download, error) {
	return nil, reports.ErrNotFound
}

func (noReports) Publish(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (reports.Version, error) {
	return reports.Version{}, reports.ErrNotFound
}

func (noReports) Withdraw(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, string) (reports.Version, error) {
	return reports.Version{}, reports.ErrNotFound
}

func (noReports) Downloads(context.Context, policy.InternalScope, id.ID, id.ID) ([]reports.Download, error) {
	return nil, reports.ErrNotFound
}

func (noReports) PortalList(context.Context, policy.PortalScope, id.ID) ([]reports.Published, error) {
	return nil, reports.ErrNotFound
}

func (noReports) PortalOpen(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID) (*attachments.Download, error) {
	return nil, reports.ErrNotFound
}

func (noReports) PortalOpenDOCX(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID) (*attachments.Download, error) {
	return nil, reports.ErrNotFound
}

func (noReports) RendererAvailable() bool { return false }

// reportsAPI implements the report routes. Every route is open to internal
// users; the service limits them to engagements within their scope.
type reportsAPI struct {
	reports ReportAdmin
	// settings tell the version list whether review is required.
	settings SettingsAdmin
	// files sends the PDF like any engagement file.
	files *filesAPI
	log   *slog.Logger
}

func (a *reportsAPI) getSummary(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	s, err := a.reports.GetSummary(r.Context(), sc, eid)
	a.respondSummary(w, r, s, err)
}

func (a *reportsAPI) putSummary(w http.ResponseWriter, r *http.Request, eid id.ID, ifMatch *string) {
	// A summary that was never saved has version 0, which is a valid ETag
	// here only (every other object starts at 1).
	var version uint32
	if ifMatch == nil || *ifMatch != `"0"` {
		v, ok := requireVersion(w, r, ifMatch)
		if !ok {
			return
		}
		version = v
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ReportSummaryInput
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.Summary, 0, reports.MaxSummary) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	s, err := a.reports.PutSummary(r.Context(), sc, actorOf(r), eid, version, req.Summary)
	a.respondSummary(w, r, s, err)
}

func (a *reportsAPI) respondSummary(w http.ResponseWriter, r *http.Request, s reports.Summary, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ReportSummary{Summary: s.Body, Doc: s.Doc, Version: int(s.Version)}
	if s.UpdatedBy != nil {
		out.UpdatedBy = &internalapi.UserRef{Id: s.UpdatedBy.ID, DisplayName: s.UpdatedBy.Name}
		out.UpdatedAt = pointerTo(s.UpdatedAt)
	}
	setETag(w, s.Version)
	writeJSON(w, http.StatusOK, out)
}

func (a *reportsAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	items, err := a.reports.List(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	st, err := a.settings.Get(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ReportVersionList{
		Items: make([]internalapi.ReportVersion, 0, len(items)), RendererAvailable: a.reports.RendererAvailable(),
		ReviewRequired: st.ReviewRequired,
	}
	for _, v := range items {
		out.Items = append(out.Items, apiReportVersion(v))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *reportsAPI) get(w http.ResponseWriter, r *http.Request, eid, rid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	v, err := a.reports.Get(r.Context(), sc, eid, rid)
	a.respond(w, r, http.StatusOK, v, err)
}

func (a *reportsAPI) generate(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ReportGenerateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// A report for the client leaves draft findings out unless asked to
	// include them; a retest report keeps its round's findings.
	finalOnly := req.Retest == nil
	if req.FinalFindingsOnly != nil {
		finalOnly = *req.FinalFindingsOnly
	}
	in := reports.GenerateInput{
		TemplateVersionID: req.TemplateVersionId,
		Options: report.Options{
			IncludeAuthorizations: req.IncludeAuthorizations != nil && *req.IncludeAuthorizations,
			FinalFindingsOnly:     finalOnly,
			IncludeCWE:            req.IncludeCwe != nil && *req.IncludeCwe,
		},
		DOCX: req.Docx != nil && *req.Docx,
	}
	if req.Retest != nil {
		in.Retest = &reports.RetestInput{RetestID: req.Retest.RetestId, OriginalID: req.Retest.OriginalReportVersionId}
	}
	v, err := a.reports.Generate(r.Context(), sc, actorOf(r), eid, in)
	a.respond(w, r, http.StatusAccepted, v, err)
}

func (a *reportsAPI) finalize(w http.ResponseWriter, r *http.Request, eid, rid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ReportFinalizeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	in := reports.FinalizeInput{Reason: deref(req.Reason)}
	if req.Acknowledge != nil {
		if len(*req.Acknowledge) > maxReportAcknowledge {
			writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
			return
		}
		in.Acknowledge = *req.Acknowledge
	}
	v, err := a.reports.Finalize(r.Context(), sc, actorOf(r), eid, rid, version, in)
	a.respond(w, r, http.StatusOK, v, err)
}

func (a *reportsAPI) delete(w http.ResponseWriter, r *http.Request, eid, rid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.reports.Delete(r.Context(), sc, actorOf(r), eid, rid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// download sends the PDF as an attachment named after the version, with
// its SHA-256 in Repr-Digest; the service recorded the download.
// download sends the PDF or the DOCX of a version.
func (a *reportsAPI) download(w http.ResponseWriter, r *http.Request, eid, rid id.ID, format string) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	open := a.reports.Open
	if format == reports.FormatDOCX {
		open = a.reports.OpenDOCX
	}
	d, err := open(r.Context(), sc, actorOf(r), eid, rid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	sendReport(w, r, a.files, d)
}

// sendReport sends a report PDF or DOCX with its digest (RFC 9530). The
// service checked the file's SHA-256 against the version's.
func sendReport(w http.ResponseWriter, r *http.Request, files *filesAPI, d *attachments.Download) {
	w.Header().Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(d.SHA256)+":")
	files.send(w, r, d)
}

func (a *reportsAPI) publish(w http.ResponseWriter, r *http.Request, eid, rid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	v, err := a.reports.Publish(r.Context(), sc, actorOf(r), eid, rid)
	a.respond(w, r, http.StatusOK, v, err)
}

func (a *reportsAPI) withdraw(w http.ResponseWriter, r *http.Request, eid, rid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ReportWithdrawRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	v, err := a.reports.Withdraw(r.Context(), sc, actorOf(r), eid, rid, req.Reason)
	a.respond(w, r, http.StatusOK, v, err)
}

func (a *reportsAPI) downloads(w http.ResponseWriter, r *http.Request, eid, rid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := a.reports.Downloads(r.Context(), sc, eid, rid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ReportDownloadList{Downloads: make([]internalapi.ReportDownload, 0, len(list))}
	for _, d := range list {
		out.Downloads = append(out.Downloads, internalapi.ReportDownload{
			Id: d.ID, User: internalapi.UserRef{Id: d.User.ID, DisplayName: d.User.Name},
			Surface: internalapi.ReportDownloadSurface(d.Surface), Format: internalapi.ReportFormat(d.Format),
			Sha256: hex.EncodeToString(d.SHA256), At: d.At,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *reportsAPI) respond(w http.ResponseWriter, r *http.Request, status int, v reports.Version, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, v.Version)
	writeJSON(w, status, apiReportVersion(v))
}

// writeError maps report errors to problem responses with fixed texts.
func (a *reportsAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *reports.FieldError
	var we *reports.WarningsError
	var published *reports.RetestReportsPublishedError
	switch {
	case errors.As(err, &we):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codePreconditionsUnmet, Warnings: we.Warnings,
			Detail: "The report version raises warnings. Acknowledge exactly these warnings and give a reason.",
		})
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, reports.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, reports.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, reports.ErrFinal):
		writeProblemCode(w, r, http.StatusConflict, codeReportFinal,
			"The report version is final. It cannot be finalized again or deleted.")
	case errors.Is(err, reports.ErrNotFinal):
		writeProblemCode(w, r, http.StatusConflict, codeReportNotFinal, "Only a final report version can be published.")
	case errors.Is(err, reports.ErrPublished):
		writeProblemCode(w, r, http.StatusConflict, codeReportPublished, "The report version is published already.")
	case errors.Is(err, reports.ErrNotPublished):
		writeProblemCode(w, r, http.StatusConflict, codeReportNotPublished, "The report version is not published.")
	case errors.Is(err, reports.ErrOriginalNotPublished):
		writeProblemCode(w, r, http.StatusConflict, codeOriginalNotPublished,
			"The report version this retest report refers to is not published. Publish it first.")
	case errors.As(err, &published):
		writeProblemCode(w, r, http.StatusConflict, codeRetestReportsPublished,
			fmt.Sprintf("%d published retest reports refer to this version. Withdraw them first.", published.Count))
	case errors.Is(err, reports.ErrEngagementState):
		writeProblemCode(w, r, http.StatusConflict, codeEngagementState,
			"Reports can be published from reporting until the engagement is closed.")
	case errors.Is(err, reports.ErrNotReady):
		writeProblemCode(w, r, http.StatusConflict, codeReportNotReady, "The report version has no PDF.")
	case errors.Is(err, reports.ErrApproverIsRequester):
		writeProblemCode(w, r, http.StatusConflict, codeApproverIsRequester,
			"You requested this report version, so you cannot approve it. Another user must review it.")
	case errors.Is(err, reports.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The engagement has the maximum number of report versions.")
	case errors.Is(err, reports.ErrBusy):
		writeProblemCode(w, r, http.StatusConflict, codeReportsBusy,
			"Report versions of this engagement are being rendered. Wait for them to finish.")
	case errors.Is(err, reports.ErrNoRenderer):
		writeProblemCode(w, r, http.StatusServiceUnavailable, codeRendererNotConfigured, "No renderer is configured.")
	case errors.Is(err, attachments.ErrUnavailable):
		writeProblemCode(w, r, http.StatusInternalServerError, codeFileUnavailable, "The file cannot be read.")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		// The request ended while waiting for a Markdown parse slot.
		writeProblem(w, r, http.StatusServiceUnavailable, "")
	default:
		a.log.ErrorContext(r.Context(), "report operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func apiReportVersion(v reports.Version) internalapi.ReportVersion {
	out := internalapi.ReportVersion{
		Id: v.ID, Number: v.Number, Kind: internalapi.ReportKind(v.Kind),
		Template:              internalapi.ReportVersionTemplate{VersionId: v.Template.VersionID, Name: v.Template.Name, Number: v.Template.Number},
		Locale:                v.Locale,
		IncludeAuthorizations: v.Options.IncludeAuthorizations, FinalFindingsOnly: v.Options.FinalFindingsOnly, IncludeCwe: v.Options.IncludeCWE, Docx: v.DOCX,
		GeneratedAt: v.GeneratedAt, RequestedBy: internalapi.UserRef{Id: v.RequestedBy.ID, DisplayName: v.RequestedBy.Name},
		Status: internalapi.ReportVersionStatus(v.Status), Findings: v.Findings,
		Warnings: make([]internalapi.ReportVersionWarnings, 0, len(v.Warnings)), Approved: v.Approved,
		Version: int(v.Version), CreatedAt: v.CreatedAt,
	}
	for _, c := range v.Warnings {
		out.Warnings = append(out.Warnings, internalapi.ReportVersionWarnings(c))
	}
	if v.Retest != nil {
		out.Retest = &internalapi.ReportVersionRetest{Id: v.Retest.ID, Number: v.Retest.Number}
	}
	if v.Original != nil {
		out.Original = &internalapi.ReportVersionOriginal{
			Id: v.Original.ID, Number: v.Original.Number, PdfSha256: hex.EncodeToString(v.Original.PDFSHA256),
		}
	}
	if v.JobState != "" {
		out.JobState = pointerTo(internalapi.ReportVersionJobState(v.JobState))
	}
	if v.ErrorCode != "" {
		out.ErrorCode = pointerTo(v.ErrorCode)
	}
	if v.Diagnostics != "" {
		out.Diagnostics = pointerTo(v.Diagnostics)
	}
	if v.Status == reports.StatusReady {
		out.PdfSha256 = pointerTo(hex.EncodeToString(v.PDFSHA256))
		out.PdfSize = pointerTo(v.PDFSize)
		out.DataSha256 = pointerTo(hex.EncodeToString(v.DataSHA256))
		if len(v.DOCXSHA256) > 0 {
			out.DocxSha256 = pointerTo(hex.EncodeToString(v.DOCXSHA256))
			out.DocxSize = pointerTo(v.DOCXSize)
		}
	}
	if v.Finalized != nil {
		out.Finalized = apiReportStamp(*v.Finalized)
	}
	if v.Published != nil {
		out.Published = apiReportStamp(*v.Published)
	}
	if v.Withdrawn != nil {
		out.Withdrawn = apiReportStamp(*v.Withdrawn)
	}
	return out
}

func apiReportStamp(s reports.Stamp) *internalapi.Stamp {
	return &internalapi.Stamp{At: s.At, By: internalapi.UserRef{Id: s.By.ID, DisplayName: s.By.Name}}
}

// portalReportsAPI implements the report routes of the portal API: the
// published versions of the client's engagements.
type portalReportsAPI struct {
	svc   ReportAdmin
	reads *portalReadsAPI
	files *filesAPI
	log   *slog.Logger
}

func (a *portalReportsAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	list, err := a.svc.PortalList(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := portalapi.PortalReportList{Reports: make([]portalapi.PortalReport, 0, len(list))}
	for _, p := range list {
		ds := make([]portalapi.PortalReportDownload, 0, len(p.Downloads))
		for _, d := range p.Downloads {
			ds = append(ds, portalapi.PortalReportDownload{Name: d.Name, Format: portalapi.PortalReportDownloadFormat(d.Format), At: d.At})
		}
		rep := portalapi.PortalReport{
			Id: p.ID, Number: p.Number, Kind: portalapi.PortalReportKind(p.Kind), Locale: p.Locale, PdfSha256: hex.EncodeToString(p.SHA256), PdfSize: p.Size,
			GeneratedAt: p.GeneratedAt, PublishedAt: p.PublishedAt, Latest: p.Latest, Downloads: ds,
		}
		if len(p.DOCXSHA256) > 0 {
			rep.DocxSha256 = pointerTo(hex.EncodeToString(p.DOCXSHA256))
			rep.DocxSize = pointerTo(p.DOCXSize)
		}
		if p.Kind == report.KindRetest {
			rep.RetestNumber = pointerTo(p.RetestNumber)
			rep.Original = &portalapi.PortalReportOriginal{Number: p.OriginalNumber, PdfSha256: hex.EncodeToString(p.OriginalSHA256)}
		}
		out.Reports = append(out.Reports, rep)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *portalReportsAPI) download(w http.ResponseWriter, r *http.Request, eid, rid id.ID, format string) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	open := a.svc.PortalOpen
	if format == reports.FormatDOCX {
		open = a.svc.PortalOpenDOCX
	}
	d, err := open(r.Context(), sc, actorOf(r), eid, rid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	sendReport(w, r, a.files, d)
}

// writeError answers a portal report request: everything the client may
// not see is missing.
func (a *portalReportsAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, reports.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, attachments.ErrUnavailable):
		writeProblemCode(w, r, http.StatusInternalServerError, codeFileUnavailable, "The report cannot be read.")
	default:
		a.log.ErrorContext(r.Context(), "portal report operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}
