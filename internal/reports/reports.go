// Package reports manages the reports of engagements: the
// management summary the team writes, and immutable report versions, each
// rendered by a background job (report.render) with one template version,
// stored as an encrypted PDF among the engagement's files with the SHA-256
// of the PDF and of its data, and finalized by a second user when review
// is required.
//
// Every request-driven function takes the caller's query scope:
// the reports of an engagement outside it do not exist. The render job acts
// for the user who asked for the version (policy.JobScope).
package reports

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/templates"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits.
const (
	// MaxSummary is the length of the written management summary, in
	// characters.
	MaxSummary = 20000
	// MaxVersions bounds the report versions of one engagement (and the
	// list response). Each holds a PDF within the storage quota.
	MaxVersions = 200
	// MaxUnfinished bounds the versions of one engagement whose job has not
	// finished, so that one engagement cannot fill the render queue.
	MaxUnfinished = 3
	// MaxDiagnostics bounds the Typst messages kept with a failed version,
	// in bytes.
	MaxDiagnostics = 16 << 10
	// renderAttempts bounds the attempts of a render job: a busy or
	// unreachable renderer is retried, a broken template is not.
	renderAttempts = 3
)

// JobKind is the kind of the render job.
const JobKind = "report.render"

// Statuses of a report version.
const (
	// StatusPending: the render job has not finished.
	StatusPending = "pending"
	// StatusReady: the PDF is stored.
	StatusReady = "ready"
	// StatusFailed: the job gave up; ErrorCode says why.
	StatusFailed = "failed"
)

// Warning codes a finalization raises (stable, part of the API).
const (
	// WarnCatalogFallback: the template lacks texts in the report locale,
	// so the version shows English ones.
	WarnCatalogFallback = "report.catalog_fallback"
	// WarnFindingsNotFinal: the version includes findings that were not
	// final when it was rendered.
	WarnFindingsNotFinal = "report.findings_not_final"
	// WarnTranslationNeeded: the version includes findings whose text still
	// needed a translation.
	WarnTranslationNeeded = "report.translation_needed"
	// WarnAssetsOutOfScope: the version includes findings with an affected
	// asset the scope did not cover when it was rendered, for instance
	// after the scope changed.
	WarnAssetsOutOfScope = "report.assets_out_of_scope"
	// WarnCVSSStale: the version includes findings whose stored CVSS score
	// differs from the score the current code gives their vector; the
	// report shows the stored one.
	WarnCVSSStale = "report.cvss_stale"
	// WarnOriginalSuperseded: a retest report refers to a report version
	// although a newer final report exists now.
	WarnOriginalSuperseded = "report.original_superseded"
)

// AllWarnings lists every warning code a finalization can raise.
var AllWarnings = []string{
	WarnAssetsOutOfScope, WarnCatalogFallback, WarnCVSSStale, WarnFindingsNotFinal, WarnOriginalSuperseded, WarnTranslationNeeded,
}

// counts are what a version found when it rendered, behind its warnings.
type counts struct {
	notFinal, translation, outOfScope, staleCVSS, fallbacks sql.NullInt32
	superseded                                              bool
}

// Error codes of a failed version besides the renderer's (render.Code*)
// and the queue's (jobs.Code*).
const (
	CodeNoRenderer          = "renderer_not_configured"
	CodeTemplateUnavailable = "template_unavailable"
	CodeTemplateInvalid     = "template_invalid"
	CodeQuotaExceeded       = "quota_exceeded"
	CodeTooLarge            = "file_too_large"
	CodePayloadInvalid      = "payload_invalid"
	// CodeDOCXInvalid means the rendered DOCX failed the output check.
	CodeDOCXInvalid = "docx_invalid"
	// CodeRetestInvalid: the round of a retest report is not completed, or
	// its original is not a final report containing the round's findings.
	CodeRetestInvalid = "retest_invalid"
)

var (
	// ErrNotFound means there is no such engagement or report version
	// within the scope.
	ErrNotFound = errors.New("reports: not found")
	// ErrVersionMismatch means the object changed since the caller read it.
	ErrVersionMismatch = errors.New("reports: changed in the meantime")
	// ErrTemplateNotFound means the requested template version does not
	// exist.
	ErrTemplateNotFound = errors.New("reports: template version not found")
	// ErrNoRenderer means no renderer is configured (renderer.url).
	ErrNoRenderer = errors.New("reports: no renderer configured")
	// ErrTooMany means the engagement has MaxVersions versions.
	ErrTooMany = errors.New("reports: too many report versions")
	// ErrBusy means MaxUnfinished versions of the engagement are rendering.
	ErrBusy = errors.New("reports: too many report versions are rendering")
	// ErrNotReady means the version has no PDF (pending or failed).
	ErrNotReady = errors.New("reports: the report version is not ready")
	// ErrFinal means the version is final: it cannot be finalized again or
	// deleted.
	ErrFinal = errors.New("reports: the report version is final")
	// ErrApproverIsRequester means the user who asked for the version tried
	// to finalize it while review is required.
	ErrApproverIsRequester = errors.New("reports: the requester cannot approve the report version")
)

// WarningsError means the finalization raises warnings that the request did
// not acknowledge exactly. Warnings are the ones raised now, sorted.
type WarningsError struct{ Warnings []string }

func (e *WarningsError) Error() string {
	return "unacknowledged warnings: " + strings.Join(e.Warnings, ",")
}

// Field error reasons.
const (
	ReasonInvalid     = "invalid"
	ReasonRequired    = "required"
	ReasonUnknown     = "unknown_template_version"
	ReasonUnsupported = "unsupported_data_schema"
	// ReasonKindMismatch: the template reads the data of another kind.
	ReasonKindMismatch = "template_kind_mismatch"
	// ReasonUnknownRetest: no such round of the engagement.
	ReasonUnknownRetest = "unknown_retest"
	// ReasonRetestNotCompleted: the round is not completed.
	ReasonRetestNotCompleted = "retest_not_completed"
	// ReasonNotFinalReport: the original is not a final report version of
	// the engagement.
	ReasonNotFinalReport = "not_final_report"
	// ReasonFindingsNotInOriginal: the original does not contain every
	// finding of the round.
	ReasonFindingsNotInOriginal = "findings_not_in_original"
	// ReasonNotForRetest: a retest report takes no options.
	ReasonNotForRetest = "not_for_retest"
)

// FieldError rejects an input field.
type FieldError struct{ Field, Reason string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Reason }

// Ref names a user.
type Ref struct {
	ID   id.ID
	Name string
}

// Summary is the written management summary of an engagement. Version is 0
// before the first save.
type Summary struct {
	Body      string
	Doc       markdown.Node
	Version   uint32
	UpdatedBy *Ref
	UpdatedAt time.Time
}

// TemplateRef names the template version a report version was rendered
// with.
type TemplateRef struct {
	VersionID id.ID
	Name      string
	Number    int
}

// Version is a report version.
type Version struct {
	ID     id.ID
	Number int
	// Kind is report.KindReport or report.KindRetest. A retest
	// report names its round and the report version it refers to.
	Kind     string
	Retest   *RetestRef
	Original *OriginalRef
	Template TemplateRef
	Locale   string
	Options  report.Options
	// DOCX is whether the version was asked for with a DOCX next to its
	// PDF.
	DOCX        bool
	GeneratedAt time.Time
	RequestedBy Ref
	// Status is StatusPending, StatusReady or StatusFailed; JobState is
	// queued or running while pending.
	Status, JobState string
	// ErrorCode and Diagnostics explain a failed version; Diagnostics are
	// Typst's messages, which can quote report content.
	ErrorCode, Diagnostics string
	// PDFSHA256, PDFSize and DataSHA256 are set when ready.
	PDFSHA256  []byte
	PDFSize    int64
	DataSHA256 []byte
	// DOCXSHA256 and DOCXSize are set when ready with a DOCX.
	DOCXSHA256 []byte
	DOCXSize   int64
	// Findings counts the included findings; Warnings are the codes a
	// finalization raises, from what the job found. The job finds them
	// when it renders: Findings is nil and Warnings empty until the
	// version is ready.
	Findings *int
	Warnings []string
	// Finalized is set for a final version; Approved when review was
	// required.
	Finalized *Stamp
	Approved  bool
	// Published is set while the version is published to the client's
	// portal; Withdrawn when its last publication was withdrawn.
	Published *Stamp
	Withdrawn *Stamp
	Version   uint32
	CreatedAt time.Time
}

// RetestRef names the round of a retest report.
type RetestRef struct {
	ID     id.ID
	Number int
}

// OriginalRef names the report version a retest report refers to, with the
// SHA-256 of its PDF.
type OriginalRef struct {
	ID        id.ID
	Number    int
	PDFSHA256 []byte
}

// Stamp is who did something when.
type Stamp struct {
	By Ref
	At time.Time
}

// Final reports whether the version is final.
func (v Version) Final() bool { return v.Finalized != nil }

// GenerateInput asks for a report version. With Retest it asks for a
// retest report, whose options must stay unset.
type GenerateInput struct {
	TemplateVersionID id.ID
	Options           report.Options
	Retest            *RetestInput
	// DOCX asks for a DOCX next to the PDF, from the same data.
	DOCX bool
}

// RetestInput names the completed round of a retest report and the final
// report version it refers to, which must contain every finding of the
// round.
type RetestInput struct {
	RetestID, OriginalID id.ID
}

// FinalizeInput finalizes a report version.
type FinalizeInput struct {
	// Acknowledge must list exactly the warnings the version raises.
	Acknowledge []string
	// Reason is required when warnings are acknowledged.
	Reason string
}

// Files stores and reads the PDFs (attachments.Service).
type Files interface {
	StoreReportFiles(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, docs []attachments.ReportFile,
		commit attachments.CommitFiles) ([]attachments.File, error)
	// OpenStored opens a PDF the service found within the caller's scope;
	// the service records the download.
	OpenStored(ctx context.Context, f attachments.Stored) (*attachments.Download, error)
	RemoveBlobs(ctx context.Context, fids []id.ID, why string)
	report.EvidenceOpener
}

// Templates opens template versions (templates.Service), checked against
// their SHA-256.
type Templates interface {
	Open(ctx context.Context, tid, vid id.ID) (templates.Version, map[string][]byte, error)
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Keys make the MAC of a finalization reason in the audit log.
	Keys  *audit.Keyring
	Files Files
	// Templates and Renderer are used by the render job; a nil Renderer
	// means no renderer is configured and versions cannot be requested.
	Templates Templates
	Renderer  templates.Renderer
	// MaxBundleBytes is renderer.max_bundle_bytes.
	MaxBundleBytes int64
	// MaxOutputBytes is renderer.max_output_bytes: it bounds a version's
	// PDF and DOCX together. Zero leaves the DOCX to
	// the renderer client's own limit.
	MaxOutputBytes int64
	// Slot is the application's one render slot, shared with template
	// previews; nil gives the service its own (tests).
	Slot render.Slot
	Log  *slog.Logger
	Now  func() time.Time
	// Mail tells the client's portal users about a published version;
	// nil: no notification.
	Mail *mail.Service
}

// Service manages report summaries and versions.
type Service struct {
	o       Options
	q       *store.Queries
	mail    *mail.Service
	builder *report.Builder
	// slot lets one render at a time hold its bundle and output in memory;
	// the renderer renders one at a time anyway.
	slot render.Slot
}

// New returns a report service.
func New(o Options) *Service {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Slot == nil {
		o.Slot = render.NewSlot()
	}
	return &Service{o: o, q: store.New(o.DB), builder: report.NewBuilder(o.DB), slot: o.Slot, mail: o.Mail}
}

// RendererAvailable reports whether versions can be requested.
func (s *Service) RendererAvailable() bool { return s.o.Renderer != nil }

// TemplateInUse returns templates.Options.InUse: whether a report version
// references a template version.
func TemplateInUse(db *sql.DB) func(ctx context.Context, vid id.ID) (bool, error) {
	q := store.New(db)
	return func(ctx context.Context, vid id.ID) (bool, error) {
		n, err := q.ReportTemplateVersionInUse(ctx, vid)
		return n > 0, err
	}
}

// GetSummary returns the written management summary of an engagement within
// the scope; Version 0 when none was saved.
func (s *Service) GetSummary(ctx context.Context, sc policy.InternalScope, eid id.ID) (Summary, error) {
	if err := check(ctx, s.q, sc, eid); err != nil {
		return Summary{}, err
	}
	return getSummary(ctx, s.q, sc, eid)
}

func getSummary(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (Summary, error) {
	r, err := q.GetReportSummary(ctx, store.GetReportSummaryParams{EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Summary{Doc: markdown.Parse("")}, nil
	}
	if err != nil {
		return Summary{}, fmt.Errorf("reading summary: %w", err)
	}
	var doc markdown.Node
	if r.DocVersion != markdown.Version || json.Unmarshal(r.Doc, &doc) != nil {
		if doc, err = markdown.ParseFor(ctx, sc.UserID.String(), r.Body); err != nil {
			return Summary{}, err
		}
	}
	return Summary{
		Body: r.Body, Doc: doc, Version: r.Version, UpdatedBy: &Ref{ID: r.UpdatedBy, Name: r.UpdatedByName}, UpdatedAt: r.UpdatedAt,
	}, nil
}

// PutSummary saves the written management summary of an engagement last
// read at version (0: none saved yet). Empty text clears it. The text is
// not audited, only that it changed.
func (s *Service) PutSummary(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32, body string) (Summary, error) {
	body, ok := validate.Text(body, MaxSummary)
	if !ok {
		return Summary{}, &FieldError{Field: "summary", Reason: ReasonInvalid}
	}
	doc, err := markdown.ParseFor(ctx, sc.UserID.String(), body)
	if err != nil {
		return Summary{}, err
	}
	tree, err := json.Marshal(doc)
	if err != nil {
		return Summary{}, fmt.Errorf("encoding summary: %w", err)
	}
	var out Summary
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		current, err := q.LockReportSummary(ctx, eid)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if version != 0 {
				return ErrVersionMismatch
			}
			err = q.CreateReportSummary(ctx, store.CreateReportSummaryParams{
				EngagementID: eid, Body: body, Doc: tree, DocVersion: markdown.Version, UpdatedBy: a.UserID,
			})
		case err != nil:
			return fmt.Errorf("locking summary: %w", err)
		case current != version:
			return ErrVersionMismatch
		default:
			err = q.UpdateReportSummary(ctx, store.UpdateReportSummaryParams{
				Body: body, Doc: tree, DocVersion: markdown.Version, UpdatedBy: a.UserID, EngagementID: eid,
			})
		}
		if err != nil {
			return fmt.Errorf("saving summary: %w", err)
		}
		record(a.Event(audit.ActionReportSummaryUpdate, audit.OutcomeSuccess, eid, map[string]string{
			"length": strconv.Itoa(len([]rune(body))),
		}))
		out, err = getSummary(ctx, q, sc, eid)
		return err
	})
	return out, err
}

// List returns the report versions of an engagement within the scope,
// newest first.
func (s *Service) List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Version, error) {
	if err := check(ctx, s.q, sc, eid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListReportVersions(ctx, store.ListReportVersionsParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxVersions,
	})
	if err != nil {
		return nil, fmt.Errorf("listing report versions: %w", err)
	}
	out := make([]Version, 0, len(rows))
	for _, r := range rows {
		out = append(out, versionOf(store.GetReportVersionRow(r)))
	}
	return out, nil
}

// Get returns a report version within the scope.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, eid, rid id.ID) (Version, error) {
	return get(ctx, s.q, sc, eid, rid)
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, rid id.ID) (Version, error) {
	r, err := q.GetReportVersion(ctx, store.GetReportVersionParams{ID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, ErrNotFound
	}
	if err != nil {
		return Version{}, fmt.Errorf("reading report version: %w", err)
	}
	return versionOf(r), nil
}

// versionOf converts a row. A pending version whose job finished or is gone
// (abandoned, or failed after its last retry) is failed with the job's code.
func versionOf(r store.GetReportVersionRow) Version {
	v := Version{
		ID: r.ID, Number: int(r.Number), Kind: r.Kind,
		Template:    TemplateRef{VersionID: r.TemplateVersionID, Name: r.TemplateName, Number: int(r.TemplateVersionNumber)},
		Locale:      r.Locale,
		Options:     report.Options{IncludeAuthorizations: r.IncludeAuthorizations, FinalFindingsOnly: r.FinalFindingsOnly, IncludeCWE: r.IncludeCwe},
		GeneratedAt: r.GeneratedAt.UTC(), RequestedBy: Ref{ID: r.RequestedBy, Name: r.RequestedByName},
		Status: r.Status, ErrorCode: r.ErrorCode, Diagnostics: r.Diagnostics,
		PDFSHA256: r.PdfSha256, PDFSize: r.PdfSize.Int64, DataSHA256: r.DataSha256,
		DOCX: r.Docx, DOCXSHA256: r.DocxSha256, DOCXSize: r.DocxSize.Int64,
		Warnings: []string{},
		Approved: r.Approved, Version: r.Version, CreatedAt: r.CreatedAt,
	}
	if r.Status == StatusReady && r.Findings.Valid {
		n := int(r.Findings.Int32)
		v.Findings = &n
		v.Warnings = warnings(counts{
			notFinal: r.FindingsNotFinal, translation: r.TranslationNeeded, outOfScope: r.AssetsOutOfScope,
			staleCVSS: r.CvssStale, fallbacks: r.CatalogFallbacks, superseded: r.OriginalSuperseded,
		})
	}
	if r.RetestID.Valid {
		v.Retest = &RetestRef{ID: r.RetestID.ID, Number: int(r.RetestNumber.Int32)}
	}
	if r.OriginalReportVersionID.Valid {
		v.Original = &OriginalRef{ID: r.OriginalReportVersionID.ID, Number: int(r.OriginalNumber.Int32), PDFSHA256: r.OriginalPdfSha256}
	}
	if r.Status == StatusPending {
		switch r.JobState.String {
		case jobs.StateQueued, jobs.StateRunning:
			v.JobState = r.JobState.String
		default:
			v.Status, v.ErrorCode = StatusFailed, r.JobErrorCode.String
			if v.ErrorCode == "" {
				v.ErrorCode = jobs.CodeAbandoned
			}
		}
	}
	if r.FinalizedAt.Valid && r.FinalizedBy.Valid {
		v.Finalized = &Stamp{By: Ref{ID: r.FinalizedBy.ID, Name: r.FinalizedByName.String}, At: r.FinalizedAt.Time}
	}
	switch {
	case r.WithdrawnAt.Valid && r.WithdrawnBy.Valid:
		v.Withdrawn = &Stamp{By: Ref{ID: r.WithdrawnBy.ID, Name: r.WithdrawnByName.String}, At: r.WithdrawnAt.Time}
	case r.PublishedAt.Valid && r.PublishedBy.Valid:
		v.Published = &Stamp{By: Ref{ID: r.PublishedBy.ID, Name: r.PublishedByName.String}, At: r.PublishedAt.Time}
	}
	return v
}

// warnings are the codes a finalization raises, sorted.
func warnings(c counts) []string {
	w := []string{}
	for _, x := range []struct {
		n    int32
		code string
	}{
		{c.fallbacks.Int32, WarnCatalogFallback},
		{c.notFinal.Int32, WarnFindingsNotFinal},
		{c.translation.Int32, WarnTranslationNeeded},
		{c.outOfScope.Int32, WarnAssetsOutOfScope},
		{c.staleCVSS.Int32, WarnCVSSStale},
		{map[bool]int32{true: 1}[c.superseded], WarnOriginalSuperseded},
	} {
		if x.n > 0 {
			w = append(w, x.code)
		}
	}
	slices.Sort(w)
	return w
}

// Generate asks for a report version of an engagement within the scope: it
// is numbered and queued for rendering in the engagement's report locale,
// as of now (to the second). The job reads the engagement when it runs.
func (s *Service) Generate(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in GenerateInput) (Version, error) {
	if s.o.Renderer == nil {
		return Version{}, ErrNoRenderer
	}
	var out Version
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		e, err := lockEngagement(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		tv, err := q.GetReportTemplateVersionForReport(ctx, in.TemplateVersionID)
		if errors.Is(err, sql.ErrNoRows) {
			return &FieldError{Field: "template_version_id", Reason: ReasonUnknown}
		}
		if err != nil {
			return fmt.Errorf("reading template version: %w", err)
		}
		if int(tv.DataSchema) != report.SchemaVersion {
			return &FieldError{Field: "template_version_id", Reason: ReasonUnsupported}
		}
		kind := report.KindReport
		if in.Retest != nil {
			kind = report.KindRetest
		}
		if tv.Kind != kind {
			return &FieldError{Field: "template_version_id", Reason: ReasonKindMismatch}
		}
		var retestID, originalID id.NullID
		if in.Retest != nil {
			if err := checkRetestInput(ctx, q, eid, in); err != nil {
				return err
			}
			retestID = id.NullID{ID: in.Retest.RetestID, Valid: true}
			originalID = id.NullID{ID: in.Retest.OriginalID, Valid: true}
		}
		n, err := q.CountReportVersions(ctx, eid)
		if err != nil {
			return fmt.Errorf("counting report versions: %w", err)
		}
		switch {
		case n.Total >= MaxVersions:
			return ErrTooMany
		case n.Unfinished >= MaxUnfinished:
			return ErrBusy
		}
		rid, err := id.New()
		if err != nil {
			return err
		}
		jid, err := jobs.Enqueue(ctx, q, JobKind, payload{Version: rid}, jobs.EnqueueOptions{MaxAttempts: renderAttempts})
		if err != nil {
			return err
		}
		// Numbers are never reused (a deleted version's PDF may be around).
		if err := q.NextReportNumber(ctx, eid); err != nil {
			return fmt.Errorf("counting the report number: %w", err)
		}
		number, err := q.GetLastReportNumber(ctx, eid)
		if err != nil {
			return fmt.Errorf("reading the report number: %w", err)
		}
		at := s.o.Now().UTC().Truncate(time.Second)
		if err := q.CreateReportVersion(ctx, store.CreateReportVersionParams{
			ID: rid, EngagementID: eid, Number: number, Kind: kind, RetestID: retestID, OriginalReportVersionID: originalID,
			TemplateVersionID: in.TemplateVersionID, Locale: e.ReportLocale,
			IncludeAuthorizations: in.Options.IncludeAuthorizations, FinalFindingsOnly: in.Options.FinalFindingsOnly,
			IncludeCwe: in.Options.IncludeCWE, Docx: in.DOCX,
			GeneratedAt: at, RequestedBy: a.UserID, JobID: jid,
		}); err != nil {
			return fmt.Errorf("creating report version: %w", err)
		}
		details := map[string]string{
			"report_version_id": rid.String(), "number": strconv.FormatUint(uint64(number), 10), "kind": kind,
			"template_version_id": in.TemplateVersionID.String(), "locale": e.ReportLocale,
			"include_authorizations": strconv.FormatBool(in.Options.IncludeAuthorizations),
			"final_findings_only":    strconv.FormatBool(in.Options.FinalFindingsOnly),
			"include_cwe":            strconv.FormatBool(in.Options.IncludeCWE), "docx": strconv.FormatBool(in.DOCX),
			"job_id": jid.String(),
		}
		if in.Retest != nil {
			details["retest_id"], details["original_report_version_id"] = in.Retest.RetestID.String(), in.Retest.OriginalID.String()
		}
		record(a.Event(audit.ActionReportGenerate, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	return out, err
}

// checkRetestInput checks a retest report request under the engagement's
// lock: no options, a completed round of the engagement and a final report
// version of it that contains every finding of the round.
func checkRetestInput(ctx context.Context, q *store.Queries, eid id.ID, in GenerateInput) error {
	if in.Options != (report.Options{}) {
		return &FieldError{Field: "options", Reason: ReasonNotForRetest}
	}
	r, err := q.GetRetestReportRound(ctx, store.GetRetestReportRoundParams{ID: in.Retest.RetestID, EngagementID: eid})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return &FieldError{Field: "retest_id", Reason: ReasonUnknownRetest}
	case err != nil:
		return fmt.Errorf("reading retest round: %w", err)
	case r.State != store.RetestsStateCompleted:
		return &FieldError{Field: "retest_id", Reason: ReasonRetestNotCompleted}
	}
	o, err := q.GetRetestReportOriginal(ctx, store.GetRetestReportOriginalParams{ID: in.Retest.OriginalID, EngagementID: eid})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return &FieldError{Field: "original_report_version_id", Reason: ReasonNotFinalReport}
	case err != nil:
		return fmt.Errorf("reading the original report version: %w", err)
	case o.Kind != report.KindReport || !o.FinalizedAt.Valid:
		return &FieldError{Field: "original_report_version_id", Reason: ReasonNotFinalReport}
	}
	missing, err := q.CountRetestFindingsNotInReport(ctx, store.CountRetestFindingsNotInReportParams{
		RetestID: in.Retest.RetestID, EngagementID: eid, ReportVersionID: in.Retest.OriginalID,
	})
	if err != nil {
		return fmt.Errorf("checking the findings of the round: %w", err)
	}
	if missing > 0 {
		return &FieldError{Field: "original_report_version_id", Reason: ReasonFindingsNotInOriginal}
	}
	return nil
}

// Finalize makes a ready report version final, if it was last read at
// version. With review required, the user who asked for it cannot. The
// warnings the version raises must be acknowledged exactly and with a
// reason, which the timeline records; the audit log keeps its MAC.
func (s *Service) Finalize(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32,
	in FinalizeInput,
) (Version, error) {
	reason, ok := validate.Text(in.Reason, lifecycle.MaxReason)
	if !ok {
		return Version{}, &FieldError{Field: "reason", Reason: ReasonInvalid}
	}
	var out Version
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		r, err := q.LockReportVersion(ctx, store.LockReportVersionParams{ID: rid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking report version: %w", err)
		}
		switch {
		case r.Version != version:
			return ErrVersionMismatch
		case r.FinalizedAt.Valid:
			return ErrFinal
		case r.Status != StatusReady:
			return ErrNotReady
		}
		review, err := q.ShareReviewRequired(ctx)
		if err != nil {
			return fmt.Errorf("reading review.required: %w", err)
		}
		if review && r.RequestedBy == a.UserID {
			return ErrApproverIsRequester
		}
		raised := warnings(counts{
			notFinal: r.FindingsNotFinal, translation: r.TranslationNeeded, outOfScope: r.AssetsOutOfScope,
			staleCVSS: r.CvssStale, fallbacks: r.CatalogFallbacks, superseded: r.OriginalSuperseded,
		})
		if !lifecycle.Acknowledges(in.Acknowledge, raised) {
			return &WarningsError{Warnings: raised}
		}
		if len(raised) > 0 && reason == "" {
			return &FieldError{Field: "reason", Reason: ReasonRequired}
		}
		now := s.o.Now().UTC()
		if err := q.FinalizeReportVersion(ctx, store.FinalizeReportVersionParams{
			FinalizedBy: id.NullID{ID: a.UserID, Valid: true}, FinalizedAt: sql.NullTime{Time: now, Valid: true},
			Approved: review, ID: rid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("finalizing report version: %w", err)
		}
		tid, err := id.New()
		if err != nil {
			return err
		}
		codes := strings.Join(raised, ",")
		if err := q.CreateTimelineEvent(ctx, store.CreateTimelineEventParams{
			ID: tid, EngagementID: eid, Kind: lifecycle.KindReportFinal, ReportVersionID: id.NullID{ID: rid, Valid: true},
			Warnings: codes, Reason: reason, ActorID: a.UserID, CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("recording timeline event: %w", err)
		}
		details := map[string]string{
			"report_version_id": rid.String(), "number": strconv.FormatUint(uint64(r.Number), 10),
			"approved": strconv.FormatBool(review), "warnings": codes, "timeline_event_id": tid.String(),
		}
		if reason != "" && s.o.Keys != nil {
			details["reason_key_id"], details["reason_mac"] = s.o.Keys.DetailMAC(lifecycle.ReasonMACPurpose, []byte(reason))
		}
		record(a.Event(audit.ActionReportFinalize, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	if errors.Is(err, ErrApproverIsRequester) {
		s.o.Audit.Record(ctx, a.Event(audit.ActionReportFinalize, audit.OutcomeDenied, eid, map[string]string{
			"report_version_id": rid.String(), "reason": "approver_is_requester",
		}))
	}
	return out, err
}

// Delete deletes a report version that is not final, with its PDF and
// DOCX. A pending version's job finds nothing to do.
func (s *Service) Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) error {
	var fids []id.ID
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		r, err := q.LockReportVersion(ctx, store.LockReportVersionParams{ID: rid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking report version: %w", err)
		}
		if r.FinalizedAt.Valid {
			return ErrFinal
		}
		if err := q.DeleteReportVersion(ctx, store.DeleteReportVersionParams{ID: rid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting report version: %w", err)
		}
		details := map[string]string{
			"report_version_id": rid.String(), "number": strconv.FormatUint(uint64(r.Number), 10), "status": r.Status,
		}
		for _, doc := range []struct {
			file id.NullID
			key  string
		}{{r.AttachmentID, "file_id"}, {r.DocxAttachmentID, "docx_file_id"}} {
			if !doc.file.Valid {
				continue
			}
			if err := q.DeleteAttachment(ctx, store.DeleteAttachmentParams{ID: doc.file.ID, EngagementID: eid}); err != nil {
				return fmt.Errorf("deleting a document of the version: %w", err)
			}
			details[doc.key] = doc.file.ID.String()
			fids = append(fids, doc.file.ID)
		}
		record(a.Event(audit.ActionReportDelete, audit.OutcomeSuccess, eid, details))
		return nil
	})
	if err == nil && len(fids) > 0 {
		s.o.Files.RemoveBlobs(ctx, fids, "report version deleted")
	}
	return err
}

// DOCXFileName is the download name of a version's DOCX: report-v3-en.docx.
func DOCXFileName(kind string, number int, locale string) string {
	return strings.TrimSuffix(FileName(kind, number, locale), ".pdf") + ".docx"
}

// FileName is the download name of a version's PDF: report-v3-en.pdf, or
// retest-report-v4-en.pdf for a retest report.
func FileName(kind string, number int, locale string) string {
	prefix := "report-v"
	if kind == report.KindRetest {
		prefix = "retest-report-v"
	}
	return prefix + strconv.Itoa(number) + "-" + locale + ".pdf"
}

// check requires the engagement within the scope (not purged).
func check(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) error {
	_, err := q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading engagement: %w", err)
	}
	return nil
}

// lockEngagement locks an engagement within the scope for a change of its
// content; a purged one is not found.
// lockEngagement locks an engagement for a change of its report versions
// and refuses a closed or cancelled one (lifecycle.ErrFrozen).
func lockEngagement(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (store.LockEngagementRow, error) {
	e, err := lockEngagementAnyState(ctx, q, sc, eid)
	if err == nil && lifecycle.Frozen(lifecycle.State(e.State)) {
		return e, lifecycle.ErrFrozen
	}
	return e, err
}

// lockEngagementAnyState locks an engagement in any state but purged: the
// withdrawal of a published version stays possible after closure.
func lockEngagementAnyState(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (store.LockEngagementRow, error) {
	e, err := q.LockEngagement(ctx, store.LockEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, fmt.Errorf("locking engagement: %w", err)
	}
	return e, nil
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.o.Audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}
