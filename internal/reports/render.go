package reports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/docx"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/templates"
)

// payload is the payload of a render job: a reference, never content.
type payload struct {
	Version id.ID `json:"report_version_id"`
}

// errGone means the version was deleted, purged or already rendered while
// the job ran: nothing is left to do.
var errGone = errors.New("reports: the report version is gone")

// Render is the handler of the render job (JobKind). It renders a pending
// version as of its generated_at time, and its DOCX when asked for one,
// and stores them with the version in one transaction and is idempotent: a version that is no longer pending is
// left alone. A busy or unreachable renderer is retried; a template that
// does not compile, a bundle over the limit or a full quota fail the
// version for good, with the reason (and Typst's messages) kept on it.
func (s *Service) Render(ctx context.Context, j jobs.Claimed) (any, error) {
	var p payload
	if err := json.Unmarshal(j.Payload, &p); err != nil || p.Version.IsZero() {
		return nil, jobs.Permanent(jobs.Coded(CodePayloadInvalid, fmt.Errorf("invalid payload: %w", err)))
	}
	v, err := s.q.GetReportVersionForJob(ctx, p.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil // deleted or purged before the job ran
	}
	if err != nil {
		return nil, fmt.Errorf("reading report version: %w", err)
	}
	if v.Status != StatusPending {
		return nil, nil
	}
	err = s.render(ctx, v)
	var fail *failure
	switch {
	case err == nil, errors.Is(err, errGone):
		return nil, nil
	case errors.As(err, &fail):
		return nil, s.fail(ctx, v, fail)
	default:
		return nil, err
	}
}

// failure is a permanent failure of a version with its code and, for a
// template that does not compile, Typst's messages.
type failure struct {
	code, diagnostics string
	err               error
}

func (f *failure) Error() string { return f.code + ": " + f.err.Error() }

func failed(code string, err error) *failure { return &failure{code: code, err: err} }

func (s *Service) render(ctx context.Context, v store.GetReportVersionForJobRow) error {
	if s.o.Renderer == nil {
		return failed(CodeNoRenderer, errors.New("no renderer configured"))
	}
	// One render at a time holds a bundle and a PDF in memory.
	// A worker that waits here keeps its lease by the heartbeat; a shutdown
	// ends the wait and requeues the job.
	release, err := s.slot.Acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	sc, a := policy.JobScope(v.RequestedBy), audit.Actor{UserID: v.RequestedBy, Source: audit.SourceJob}
	_, files, err := s.o.Templates.Open(ctx, v.TemplateID, v.TemplateVersionID)
	switch {
	case errors.Is(err, templates.ErrCorrupt), errors.Is(err, templates.ErrNotFound):
		return failed(CodeTemplateUnavailable, err)
	case err != nil:
		return fmt.Errorf("opening template: %w", err)
	}
	if v.TemplateKind != v.Kind {
		// Checked when the version was asked for; template versions never
		// change.
		return failed(CodeTemplateInvalid, fmt.Errorf("template of kind %q for a version of kind %q", v.TemplateKind, v.Kind))
	}
	snap, err := s.snapshot(ctx, sc, v)
	switch {
	case errors.Is(err, report.ErrNotFound):
		return errGone // purged
	case errors.Is(err, report.ErrRoundNotCompleted), errors.Is(err, report.ErrOriginalInvalid), errors.Is(err, report.ErrNotInOriginal):
		// Checked when the version was asked for; rounds and final versions
		// never change back.
		return failed(CodeRetestInvalid, err)
	case err != nil:
		return fmt.Errorf("reading report data: %w", err)
	}
	if snap.Locale() != v.Locale {
		// The locale is fixed by the first version; never expected.
		return failed(CodeTemplateInvalid, fmt.Errorf("engagement locale %q, version locale %q", snap.Locale(), v.Locale))
	}
	_, fallbacks, err := report.ResolveCatalog(files, v.Locale)
	if err != nil {
		return failed(CodeTemplateInvalid, err)
	}
	bundle, err := report.NewBundler(s.o.Files, s.o.MaxBundleBytes).Bundle(ctx, sc, a, snap, files)
	var te *report.TemplateError
	switch {
	case errors.Is(err, report.ErrTooLarge):
		return failed(render.CodeBundleTooLarge, err)
	case errors.As(err, &te):
		return failed(CodeTemplateInvalid, err)
	case err != nil:
		// report.ErrChanged (evidence deleted meanwhile) and read errors:
		// the next attempt reads the new state.
		return jobs.Coded("bundle_failed", err)
	}
	dataSum := sha256.Sum256(bundle.Files[report.DataFile])
	var pdf bytes.Buffer
	if err := s.renderOne(ctx, bundle, v, 0, &pdf); err != nil {
		return err
	}
	bundle = render.Bundle{} // only one bundle in memory at a time
	docs := []attachments.ReportFile{{Owner: attachments.Reports(), Name: FileName(v.Kind, int(v.Number), v.Locale), Content: pdf.Bytes()}}
	var docxFallbacks []string
	if v.Docx {
		var out []byte
		out, docxFallbacks, err = s.renderDOCX(ctx, sc, a, v, snap, files, int64(pdf.Len()))
		if err != nil {
			return err
		}
		docs = append(docs, attachments.ReportFile{
			Owner: attachments.ReportDOCX(), Name: DOCXFileName(v.Kind, int(v.Number), v.Locale), Content: out,
			ContentType: render.ContentTypeDOCX,
		})
	}
	pdfSum := sha256.Sum256(pdf.Bytes())
	size := int64(pdf.Len())
	_, err = s.o.Files.StoreReportFiles(ctx, sc, a, v.EngagementID, docs,
		func(q *store.Queries, record func(audit.Event), stored []attachments.File) error {
			st, err := q.LockReportVersionForJob(ctx, store.LockReportVersionForJobParams{ID: v.ID, EngagementID: v.EngagementID})
			if errors.Is(err, sql.ErrNoRows) || (err == nil && st != StatusPending) {
				return errGone
			}
			if err != nil {
				return fmt.Errorf("locking report version: %w", err)
			}
			f := stored[0]
			params := store.CompleteReportVersionParams{
				AttachmentID: id.NullID{ID: f.ID, Valid: true}, PdfSha256: pdfSum[:],
				PdfSize: sql.NullInt64{Int64: size, Valid: true}, DataSha256: dataSum[:],
				// The counts are bounded by findings.MaxFindings and the keys
				// of two catalogs.
				Findings:          count(findingCount(snap)),
				FindingsNotFinal:  count(snap.NotFinal),
				TranslationNeeded: count(snap.TranslationNeeded),
				AssetsOutOfScope:  count(snap.OutOfScope),
				CvssStale:         count(snap.StaleCVSS),
				// The keys the PDF took from en and those the DOCX took from
				// the built-in catalog: disjoint, as the DOCX takes only keys
				// the template has in no locale.
				CatalogFallbacks: count(len(fallbacks) + len(docxFallbacks)),
				ID:               v.ID, EngagementID: v.EngagementID,
			}
			details := map[string]string{
				"report_version_id": v.ID.String(), "number": strconv.FormatUint(uint64(v.Number), 10),
				"file_id": f.ID.String(), "pdf_sha256": hex.EncodeToString(pdfSum[:]),
				"data_sha256": hex.EncodeToString(dataSum[:]), "size": strconv.FormatInt(size, 10),
			}
			if len(stored) > 1 {
				d := stored[1]
				params.DocxAttachmentID = id.NullID{ID: d.ID, Valid: true}
				params.DocxSha256, params.DocxSize = d.SHA256, sql.NullInt64{Int64: d.Size, Valid: true}
				details["docx_file_id"], details["docx_sha256"] = d.ID.String(), hex.EncodeToString(d.SHA256)
				details["docx_size"] = strconv.FormatInt(d.Size, 10)
			}
			if _, err := q.CompleteReportVersion(ctx, params); err != nil {
				return fmt.Errorf("completing report version: %w", err)
			}
			// Which findings the version contains, as it shows them: the
			// portal's view of a published finding. A retest
			// report publishes none: snap.Data is empty.
			for _, f := range snap.Data.Findings {
				fid, err := id.Parse(f.ID)
				if err != nil {
					return fmt.Errorf("finding of the report data: %w", err)
				}
				if err := q.CreateReportVersionFinding(ctx, store.CreateReportVersionFindingParams{
					ReportVersionID: v.ID, FindingID: fid, EngagementID: v.EngagementID,
					Ref: uint16(f.Ref), Title: f.Title, Severity: f.Severity, //nolint:gosec // G115: refs ≤ findings.MaxFindings.
				}); err != nil {
					return fmt.Errorf("recording the findings of the report version: %w", err)
				}
			}
			record(a.Event(audit.ActionReportRender, audit.OutcomeSuccess, v.EngagementID, details))
			return nil
		})
	var qe *attachments.QuotaError
	switch {
	case err == nil, errors.Is(err, errGone):
		return err
	case errors.Is(err, attachments.ErrNotFound):
		return errGone // purged while rendering
	case errors.As(err, &qe):
		return failed(CodeQuotaExceeded, err)
	case errors.Is(err, attachments.ErrTooLarge), errors.Is(err, attachments.ErrTooMany):
		return failed(CodeTooLarge, err)
	default:
		return fmt.Errorf("storing the documents: %w", err)
	}
}

// renderOne renders a bundle of at most maxBytes (0: the client's limit)
// to w. A renderer error that retrying cannot fix fails the version with
// its code (and the engine's messages).
func (s *Service) renderOne(ctx context.Context, b render.Bundle, v store.GetReportVersionForJobRow, maxBytes int64, w *bytes.Buffer) error {
	if _, err := s.o.Renderer.Render(ctx, b, render.Params{CreatedAt: v.GeneratedAt, MaxBytes: maxBytes}, w); err != nil {
		var re *render.Error
		if errors.As(err, &re) && !re.Temporary() && re.Code != render.CodeUnauthorized {
			return &failure{code: re.Code, diagnostics: re.Diagnostics, err: err}
		}
		return jobs.Coded("render."+render.CodeOf(err), err)
	}
	return nil
}

// renderDOCX renders the DOCX of a version from the same snapshot as its
// PDF, checks it (no macros, embedded objects, external targets
// other than web links, or fields that load files) and dates it as of
// generated_at, since Pandoc's sandbox fixes the clock. It returns the keys
// taken from the built-in catalog.
//
// The PDF of pdfBytes is in memory meanwhile: the DOCX may use what it left
// of renderer.max_output_bytes, so that the render peak stays the bundle
// and one output's worth, plus the dated copy.
func (s *Service) renderDOCX(ctx context.Context, sc policy.InternalScope, a audit.Actor, v store.GetReportVersionForJobRow,
	snap *report.Snapshot, files map[string][]byte, pdfBytes int64,
) ([]byte, []string, error) {
	var maxBytes int64
	if s.o.MaxOutputBytes > 0 {
		if maxBytes = s.o.MaxOutputBytes - pdfBytes; maxBytes <= 0 {
			return nil, nil, failed(render.CodeOutputTooLarge, errors.New("the PDF leaves no room for the DOCX in renderer.max_output_bytes"))
		}
	}
	bundle, used, err := report.NewBundler(s.o.Files, s.o.MaxBundleBytes).DOCXBundle(ctx, sc, a, snap, files, templates.BuiltinFor(v.Kind))
	var te *report.TemplateError
	switch {
	case errors.Is(err, report.ErrTooLarge):
		return nil, nil, failed(render.CodeBundleTooLarge, err)
	case errors.As(err, &te):
		return nil, nil, failed(CodeTemplateInvalid, err)
	case err != nil:
		return nil, nil, jobs.Coded("bundle_failed", err)
	}
	var out bytes.Buffer
	// The bundle is not used after this call, so the collector may reclaim it
	// before the dated copy below (the render memory peak).
	if err := s.renderOne(ctx, bundle, v, maxBytes, &out); err != nil {
		return nil, nil, err
	}
	if err := docx.Check(out.Bytes(), docx.Output); err != nil {
		// Never expected: the document is built without raw content.
		return nil, nil, &failure{code: CodeDOCXInvalid, diagnostics: strings.Join(docx.Problems(err), "\n"), err: err}
	}
	dated, err := docx.Finish(out.Bytes(), v.GeneratedAt)
	if err != nil {
		return nil, nil, failed(CodeDOCXInvalid, err)
	}
	return dated, used, nil
}

// snapshot reads the data of a version of either kind.
func (s *Service) snapshot(ctx context.Context, sc policy.InternalScope, v store.GetReportVersionForJobRow) (*report.Snapshot, error) {
	if v.Kind == report.KindRetest {
		if !v.RetestID.Valid || !v.OriginalReportVersionID.Valid {
			return nil, report.ErrOriginalInvalid // the database CHECK forbids it
		}
		return s.builder.RetestSnapshot(ctx, sc, v.EngagementID, v.RetestID.ID, v.OriginalReportVersionID.ID, v.GeneratedAt)
	}
	opts := report.Options{IncludeAuthorizations: v.IncludeAuthorizations, FinalFindingsOnly: v.FinalFindingsOnly, IncludeCWE: v.IncludeCwe}
	return s.builder.Snapshot(ctx, sc, v.EngagementID, v.GeneratedAt, opts)
}

// findingCount is the number of findings a version shows: the results of a
// retest report.
func findingCount(s *report.Snapshot) int {
	if s.Retest != nil {
		return len(s.Retest.Results)
	}
	return len(s.Data.Findings)
}

// fail marks a version failed and returns the permanent error that fails
// its job. The code is logged; the diagnostics, which can quote report
// content, are kept on the version only.
func (s *Service) fail(ctx context.Context, v store.GetReportVersionForJobRow, f *failure) error {
	diag := truncate(f.diagnostics, MaxDiagnostics)
	if _, err := s.q.FailReportVersion(ctx, store.FailReportVersionParams{ErrorCode: f.code, Diagnostics: diag, ID: v.ID}); err != nil {
		// The job still fails with the code, which the version shows.
		s.o.Log.WarnContext(ctx, "marking report version failed", slog.String("report_version_id", v.ID.String()),
			slog.String("error", err.Error()))
	}
	a := audit.Actor{UserID: v.RequestedBy, Source: audit.SourceJob}
	s.o.Audit.Record(ctx, a.Event(audit.ActionReportRender, audit.OutcomeFailure, v.EngagementID, map[string]string{
		"report_version_id": v.ID.String(), "number": strconv.FormatUint(uint64(v.Number), 10), "code": f.code,
	}))
	return jobs.Permanent(jobs.Coded(f.code, f.err))
}

// truncate cuts s to at most n bytes at a character boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// count is a count the render job found, stored with the ready version.
func count(n int) sql.NullInt32 {
	return sql.NullInt32{Int32: int32(min(n, math.MaxInt32)), Valid: true} //nolint:gosec // G115: clamped above.
}
