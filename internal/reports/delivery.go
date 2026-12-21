package reports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Report delivery: the team publishes final versions to
// the client's portal and withdraws them; every download of a PDF, from
// either surface, is recorded with the user and the SHA-256 of what was
// served, in one transaction with its audit event, before the first byte.

// Surfaces of a download.
const (
	SurfaceInternal = "internal"
	SurfacePortal   = "portal"
)

// Formats of a downloaded document.
const (
	FormatPDF  = "pdf"
	FormatDOCX = "docx"
)

// MaxDownloadsListed bounds a list of downloads.
const MaxDownloadsListed = 1000

// maxPortalDownloads bounds the downloads the portal shows per version.
const maxPortalDownloads = 100

var (
	// ErrNotFinal means only a final version can be published.
	ErrNotFinal = errors.New("reports: the report version is not final")
	// ErrPublished means the version is published already.
	ErrPublished = errors.New("reports: the report version is published")
	// ErrNotPublished means the version is not published.
	ErrNotPublished = errors.New("reports: the report version is not published")
	// ErrOriginalNotPublished means a retest report refers to a report
	// version that is not published (never, or withdrawn): the client would
	// get the hash of a document it does not have. Publish the original first.
	ErrOriginalNotPublished = errors.New("reports: the original of the retest report is not published")
	// ErrEngagementState means the engagement's state does not allow
	// publishing (before reporting); a closed or cancelled engagement
	// gives lifecycle.ErrFrozen.
	ErrEngagementState = errors.New("reports: not in this engagement state")
	// errDigest means a document did not match its recorded SHA-256 while
	// it was sent.
	errDigest = errors.New("reports: the document does not match its SHA-256")
)

// RetestReportsPublishedError means a report version cannot be withdrawn
// while Count published retest reports refer to it: withdraw them first.
type RetestReportsPublishedError struct {
	Count int
}

func (e *RetestReportsPublishedError) Error() string {
	return fmt.Sprintf("reports: %d published retest reports refer to the version", e.Count)
}

// Publishable reports whether versions of an engagement in state st may be
// published: once reporting has begun, until the engagement is closed.
func Publishable(st lifecycle.State) bool {
	switch st {
	case lifecycle.Reporting, lifecycle.Delivered, lifecycle.Remediation, lifecycle.Retest:
		return true
	case lifecycle.Draft, lifecycle.Scoping, lifecycle.Ready, lifecycle.Testing, lifecycle.Closed, lifecycle.Cancelled, lifecycle.Purged:
		return false
	}
	return false
}

// Download is a recorded download of a report version's PDF or DOCX.
type Download struct {
	ID      id.ID
	User    Ref
	Surface string
	// Format is FormatPDF or FormatDOCX; SHA256 is that document's.
	Format string
	SHA256 []byte
	At     time.Time
}

// Published is a version as the client's portal shows it.
type Published struct {
	ID     id.ID
	Number int
	// Kind is report.KindReport or report.KindRetest; a retest report names
	// its round and the report version it refers to.
	Kind           string
	RetestNumber   int
	OriginalNumber int
	OriginalSHA256 []byte
	Locale         string
	SHA256         []byte
	Size           int64
	// DOCXSHA256 and DOCXSize are set when the version has a DOCX.
	DOCXSHA256  []byte
	DOCXSize    int64
	GeneratedAt time.Time
	PublishedAt time.Time
	// Latest marks the newest published version of its kind.
	Latest bool
	// Downloads are the portal downloads of the version (the client's own
	// people), newest first.
	Downloads []PortalDownload
}

// PortalDownload is who of the client downloaded a version when.
type PortalDownload struct {
	Name   string
	Format string
	At     time.Time
}

// Publish publishes a final version of an engagement within the scope to
// the client's portal (again, after a withdrawal). Recorded in the
// timeline and audited.
func (s *Service) Publish(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) (Version, error) {
	var out Version
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		e, err := q.LockEngagementForChange(ctx, store.LockEngagementForChangeParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking engagement: %w", err)
		}
		r, err := q.LockReportVersion(ctx, store.LockReportVersionParams{ID: rid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking report version: %w", err)
		}
		switch st := lifecycle.State(e.State); {
		case lifecycle.Frozen(st):
			return lifecycle.ErrFrozen
		case !Publishable(st):
			return ErrEngagementState
		}
		if !r.FinalizedAt.Valid {
			return ErrNotFinal
		}
		if r.Kind == report.KindRetest && !r.OriginalPublished {
			return ErrOriginalNotPublished
		}
		p, err := q.LockReportPublication(ctx, store.LockReportPublicationParams{ReportVersionID: rid, EngagementID: eid})
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("locking report publication: %w", err)
		}
		if exists && !p.WithdrawnAt.Valid {
			return ErrPublished
		}
		now := s.o.Now().UTC()
		by := id.NullID{ID: a.UserID, Valid: true}
		if exists {
			err = q.RepublishReport(ctx, store.RepublishReportParams{PublishedBy: by, PublishedAt: now, ReportVersionID: rid, EngagementID: eid})
		} else {
			err = q.CreateReportPublication(ctx, store.CreateReportPublicationParams{
				ReportVersionID: rid, EngagementID: eid, PublishedBy: by, PublishedAt: now,
			})
		}
		if err != nil {
			return fmt.Errorf("publishing report version: %w", err)
		}
		tid, err := timeline(ctx, q, eid, rid, lifecycle.KindReportPublished, "", a.UserID, now)
		if err != nil {
			return err
		}
		record(a.Event(audit.ActionReportPublish, audit.OutcomeSuccess, eid, map[string]string{
			"report_version_id": rid.String(), "number": strconv.FormatUint(uint64(r.Number), 10),
			"republished": strconv.FormatBool(exists), "timeline_event_id": tid.String(),
		}))
		// A link only, never the report or the engagement's name.
		if err := s.mail.NotifyReportPublished(ctx, q, eid); err != nil {
			return err
		}
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	return out, err
}

// Withdraw withdraws the publication of a version of an engagement within
// the scope, in any state but purged: the portal no longer lists or serves
// it. The reason is required; the timeline records it, the audit log its
// MAC.
func (s *Service) Withdraw(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, reason string) (Version, error) {
	reason, ok := validate.Text(reason, lifecycle.MaxReason)
	switch {
	case !ok:
		return Version{}, &FieldError{Field: "reason", Reason: ReasonInvalid}
	case reason == "":
		return Version{}, &FieldError{Field: "reason", Reason: ReasonRequired}
	}
	var out Version
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		// A wrongly published version can be withdrawn after closure too.
		if _, err := lockEngagementAnyState(ctx, q, sc, eid); err != nil {
			return err
		}
		r, err := q.LockReportVersion(ctx, store.LockReportVersionParams{ID: rid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking report version: %w", err)
		}
		p, err := q.LockReportPublication(ctx, store.LockReportPublicationParams{ReportVersionID: rid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) || (err == nil && p.WithdrawnAt.Valid) {
			return ErrNotPublished
		}
		if err != nil {
			return fmt.Errorf("locking report publication: %w", err)
		}
		if r.RetestReportsPublished > 0 {
			return &RetestReportsPublishedError{Count: int(r.RetestReportsPublished)}
		}
		now := s.o.Now().UTC()
		if err := q.WithdrawReportPublication(ctx, store.WithdrawReportPublicationParams{
			WithdrawnBy: id.NullID{ID: a.UserID, Valid: true}, WithdrawnAt: sql.NullTime{Time: now, Valid: true},
			ReportVersionID: rid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("withdrawing report publication: %w", err)
		}
		tid, err := timeline(ctx, q, eid, rid, lifecycle.KindReportWithdrawn, reason, a.UserID, now)
		if err != nil {
			return err
		}
		details := map[string]string{
			"report_version_id": rid.String(), "number": strconv.FormatUint(uint64(r.Number), 10),
			"timeline_event_id": tid.String(),
		}
		if s.o.Keys != nil {
			details["reason_key_id"], details["reason_mac"] = s.o.Keys.DetailMAC(lifecycle.ReasonMACPurpose, []byte(reason))
		}
		record(a.Event(audit.ActionReportWithdraw, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	return out, err
}

func timeline(ctx context.Context, q *store.Queries, eid, rid id.ID, kind, reason string, actor id.ID, at time.Time) (id.ID, error) {
	tid, err := id.New()
	if err != nil {
		return tid, err
	}
	if err := q.CreateTimelineEvent(ctx, store.CreateTimelineEventParams{
		ID: tid, EngagementID: eid, Kind: kind, ReportVersionID: id.NullID{ID: rid, Valid: true},
		Reason: reason, ActorID: actor, CreatedAt: at,
	}); err != nil {
		return tid, fmt.Errorf("recording timeline event: %w", err)
	}
	return tid, nil
}

// Open returns the PDF of a ready version of an engagement within the
// scope, recorded as a download. The PDF is authenticated
// before the record is written, and checked against its SHA-256 while it
// is read.
func (s *Service) Open(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) (*attachments.Download, error) {
	v, err := get(ctx, s.q, sc, eid, rid)
	if err != nil {
		return nil, err
	}
	if v.Status != StatusReady {
		return nil, ErrNotReady
	}
	r, err := s.q.GetReportForDownload(ctx, store.GetReportForDownloadParams{
		ID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading report version: %w", err)
	}
	if !r.AttachmentID.Valid {
		return nil, ErrNotReady
	}
	f := attachments.Stored{
		File: attachments.File{
			ID: r.AttachmentID.ID, Filename: r.Filename, ContentType: r.ContentType,
			Size: int64(r.SizeBytes), SHA256: r.FileSha256, UploadedBy: r.UploadedBy, CreatedAt: r.FileCreatedAt, //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
		},
		KeyID: r.KeyID, Wrapped: r.WrappedDek,
	}
	return s.deliver(ctx, a, eid, rid, r.Number, SurfaceInternal, FormatPDF, r.PdfSha256, f)
}

// OpenDOCX returns the DOCX of a ready version like Open. A
// version without one is not found.
func (s *Service) OpenDOCX(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) (*attachments.Download, error) {
	v, err := get(ctx, s.q, sc, eid, rid)
	if err != nil {
		return nil, err
	}
	switch {
	case !v.DOCX:
		return nil, ErrNotFound
	case v.Status != StatusReady:
		return nil, ErrNotReady
	}
	r, err := s.q.GetReportDOCXForDownload(ctx, store.GetReportDOCXForDownloadParams{
		ID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading report version: %w", err)
	}
	f := attachments.Stored{
		File: attachments.File{
			ID: r.DocxAttachmentID.ID, Filename: r.Filename, ContentType: r.ContentType,
			Size: int64(r.SizeBytes), SHA256: r.FileSha256, UploadedBy: r.UploadedBy, CreatedAt: r.FileCreatedAt, //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
		},
		KeyID: r.KeyID, Wrapped: r.WrappedDek,
	}
	return s.deliver(ctx, a, eid, rid, r.Number, SurfaceInternal, FormatDOCX, r.DocxSha256, f)
}

// PortalOpen returns the PDF of a published final version of an engagement
// of the portal user's client, recorded as a download. A version that is
// not published, withdrawn or foreign is not found.
func (s *Service) PortalOpen(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, rid id.ID) (*attachments.Download, error) {
	r, err := s.q.PortalGetReportForDownload(ctx, store.PortalGetReportForDownloadParams{
		ID: rid, EngagementID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true},
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading report version: %w", err)
	}
	if !r.AttachmentID.Valid {
		return nil, ErrNotFound
	}
	f := attachments.Stored{
		File: attachments.File{
			ID: r.AttachmentID.ID, Filename: r.Filename, ContentType: r.ContentType,
			Size: int64(r.SizeBytes), SHA256: r.FileSha256, UploadedBy: r.UploadedBy, CreatedAt: r.FileCreatedAt, //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
		},
		KeyID: r.KeyID, Wrapped: r.WrappedDek,
	}
	return s.deliver(ctx, a, eid, rid, r.Number, SurfacePortal, FormatPDF, r.PdfSha256, f)
}

// PortalOpenDOCX returns the DOCX of a published final version like
// PortalOpen. A version without one is not found.
func (s *Service) PortalOpenDOCX(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, rid id.ID) (*attachments.Download, error) {
	r, err := s.q.PortalGetReportDOCXForDownload(ctx, store.PortalGetReportDOCXForDownloadParams{
		ID: rid, EngagementID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true},
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading report version: %w", err)
	}
	f := attachments.Stored{
		File: attachments.File{
			ID: r.DocxAttachmentID.ID, Filename: r.Filename, ContentType: r.ContentType,
			Size: int64(r.SizeBytes), SHA256: r.FileSha256, UploadedBy: r.UploadedBy, CreatedAt: r.FileCreatedAt, //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
		},
		KeyID: r.KeyID, Wrapped: r.WrappedDek,
	}
	return s.deliver(ctx, a, eid, rid, r.Number, SurfacePortal, FormatDOCX, r.DocxSha256, f)
}

// deliver opens a document of a version (authenticating its first
// segment), then records the download and its audit event in one
// transaction; the caller sends the content only after that. A document
// whose stored SHA-256 differs from the version's is not served.
func (s *Service) deliver(ctx context.Context, a audit.Actor, eid, rid id.ID, number uint32, surface, format string,
	want []byte, f attachments.Stored,
) (*attachments.Download, error) {
	if len(want) != sha256.Size || !bytes.Equal(want, f.SHA256) {
		s.o.Log.ErrorContext(ctx, "report document digest differs from its file", "report_version_id", rid.String(), "format", format)
		return nil, attachments.ErrUnavailable
	}
	d, err := s.o.Files.OpenStored(ctx, f)
	if err != nil {
		return nil, err
	}
	did, err := id.New()
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := q.CreateReportDownload(ctx, store.CreateReportDownloadParams{
			ID: did, EngagementID: eid, ReportVersionID: rid, UserID: a.UserID,
			Surface: store.ReportDownloadsSurface(surface), Format: store.ReportDownloadsFormat(format), Sha256: want,
			DownloadedAt: s.o.Now().UTC(),
		}); err != nil {
			return fmt.Errorf("recording report download: %w", err)
		}
		// pdf_sha256 or docx_sha256: the key names the document, so the
		// details of a PDF download stay as they were.
		record(a.Event(audit.ActionReportDownload, audit.OutcomeSuccess, eid, map[string]string{
			"report_version_id": rid.String(), "number": strconv.FormatUint(uint64(number), 10),
			"surface": surface, "format": format, "download_id": did.String(), format + "_sha256": hex.EncodeToString(want),
		}))
		return nil
	})
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	// The name the render job gave the document (FileName).
	d.Filename = f.Filename
	d.Reader = &digestReader{r: d.Reader, h: sha256.New(), want: want}
	return d, nil
}

// digestReader fails at the end of the content if it does not match its
// SHA-256, so that a sender aborts the transfer instead of finishing it.
type digestReader struct {
	r    io.Reader
	h    hash.Hash
	want []byte
}

func (d *digestReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.h.Write(p[:n])
	if errors.Is(err, io.EOF) && !bytes.Equal(d.h.Sum(nil), d.want) {
		return n, errDigest
	}
	return n, err
}

// Downloads lists the recorded downloads of a version of an engagement
// within the scope, newest first.
func (s *Service) Downloads(ctx context.Context, sc policy.InternalScope, eid, rid id.ID) ([]Download, error) {
	if _, err := get(ctx, s.q, sc, eid, rid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListReportDownloads(ctx, store.ListReportDownloadsParams{
		ReportVersionID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxDownloadsListed,
	})
	if err != nil {
		return nil, fmt.Errorf("listing report downloads: %w", err)
	}
	out := make([]Download, 0, len(rows))
	for _, r := range rows {
		out = append(out, Download{
			ID: r.ID, User: Ref{ID: r.UserID, Name: r.DisplayName}, Surface: string(r.Surface), Format: string(r.Format),
			SHA256: r.Sha256, At: r.DownloadedAt,
		})
	}
	return out, nil
}

// PortalList returns the published final versions of an engagement of the
// portal user's client, newest first, with the client's downloads.
func (s *Service) PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]Published, error) {
	cid := id.NullID{ID: sc.ClientID(), Valid: true}
	if _, err := s.q.PortalGetEngagement(ctx, store.PortalGetEngagementParams{ID: eid, PortalClientID: cid}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := s.q.PortalListPublishedReports(ctx, store.PortalListPublishedReportsParams{
		EngagementID: eid, PortalClientID: cid, Limit: MaxVersions,
	})
	if err != nil {
		return nil, fmt.Errorf("listing published reports: %w", err)
	}
	downloads, err := s.q.PortalListReportDownloads(ctx, store.PortalListReportDownloadsParams{
		EngagementID: eid, PortalClientID: cid, Limit: MaxDownloadsListed,
	})
	if err != nil {
		return nil, fmt.Errorf("listing report downloads: %w", err)
	}
	byVersion := map[id.ID][]PortalDownload{}
	for _, d := range downloads {
		if len(byVersion[d.ReportVersionID]) < maxPortalDownloads {
			byVersion[d.ReportVersionID] = append(byVersion[d.ReportVersionID], PortalDownload{Name: d.DisplayName, Format: string(d.Format), At: d.DownloadedAt})
		}
	}
	out := make([]Published, 0, len(rows))
	latest := map[string]bool{}
	for _, r := range rows {
		ds := byVersion[r.ID]
		if ds == nil {
			ds = []PortalDownload{}
		}
		out = append(out, Published{
			ID: r.ID, Number: int(r.Number), Kind: r.Kind, RetestNumber: int(r.RetestNumber.Int32),
			OriginalNumber: int(r.OriginalNumber.Int32), OriginalSHA256: r.OriginalPdfSha256,
			Locale: r.Locale, SHA256: r.PdfSha256, Size: r.PdfSize.Int64, DOCXSHA256: r.DocxSha256, DOCXSize: r.DocxSize.Int64,
			GeneratedAt: r.GeneratedAt.UTC(), PublishedAt: r.PublishedAt, Latest: !latest[r.Kind], Downloads: ds,
		})
		latest[r.Kind] = true
	}
	return out, nil
}
