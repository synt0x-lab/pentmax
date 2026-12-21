package attachments

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/imaging"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Evidence purposes: the uploaded file, kept byte for byte, and
// its re-encoded image rendition, the only form shown inline.
const (
	PurposeEvidence        = "evidence"
	PurposeEvidencePreview = "evidence_preview"
)

const (
	// MaxEvidence bounds the evidence of one finding.
	MaxEvidence = 100
	// MaxCaption is the longest caption in characters.
	MaxCaption = 500
	// RenderWait bounds the wait for the (single) image decoding slot; an
	// upload that cannot get it in time is refused as busy.
	RenderWait = 2 * time.Minute
	// maxPosition is the largest stored position before positions are
	// compacted (SMALLINT UNSIGNED).
	maxPosition = 65535
)

// ReasonMismatch: a new order does not list exactly the finding's evidence.
const (
	ReasonTooLong  = "too_long"
	ReasonMismatch = "mismatch"
)

var (
	// ErrVersionMismatch means the evidence changed since the caller read it.
	ErrVersionMismatch = errors.New("the evidence was changed in the meantime")
	// ErrEvidenceReferenced means the finding's Markdown references the
	// evidence; the reference must be removed first.
	ErrEvidenceReferenced = errors.New("the evidence is referenced by the finding")
	// ErrBusy means no image decoding slot became free in time.
	ErrBusy = errors.New("image processing is busy")
	// ErrFindingLocked means the finding is in review or final: its
	// evidence does not change until it is back in draft.
	ErrFindingLocked = errors.New("the finding is in review or final")
)

// findingDraft is the status in which a finding's evidence may change
// (findings.StatusDraft).
const findingDraft = "draft"

// addEditor records that user changed the evidence, and so the content, of
// a finding (findings.AddEditor).
func addEditor(ctx context.Context, q *store.Queries, eid, fid, user id.ID) error {
	if err := q.AddFindingEditor(ctx, store.AddFindingEditorParams{FindingID: fid, UserID: user, EngagementID: eid}); err != nil {
		return fmt.Errorf("recording editor: %w", err)
	}
	return nil
}

// Evidence is a piece of evidence of a finding: the uploaded file's
// metadata, its caption and the state of its preview.
type Evidence struct {
	ID id.ID
	// Number is referenced from the finding's Markdown ("evidence:3").
	Number   int
	Position int
	Caption  string
	// Preview tells whether an inline rendition exists, or why not.
	Preview       imaging.Status
	Width, Height int
	Filename      string
	ContentType   string
	Size          int64
	SHA256        []byte
	UploadedBy    id.ID
	UploaderName  string
	CreatedAt     time.Time
	Version       uint32
}

func evidenceOf(id id.ID, number uint32, position uint16, caption, preview string, w, h sql.NullInt32, version uint32,
	created time.Time, filename, contentType string, size uint64, sum []byte, by id.ID, byName string,
) Evidence {
	return Evidence{
		ID: id, Number: int(number), Position: int(position), Caption: caption, Preview: imaging.Status(preview),
		Width: int(w.Int32), Height: int(h.Int32), Filename: filename, ContentType: contentType,
		Size:   int64(size), //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
		SHA256: sum, UploadedBy: by, UploaderName: byName, CreatedAt: created, Version: version,
	}
}

// ListEvidence returns the evidence of a finding within the scope, in
// order.
func (s *Service) ListEvidence(ctx context.Context, sc policy.InternalScope, eid, fid id.ID) ([]Evidence, error) {
	if err := checkFinding(ctx, s.q, sc, eid, fid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListEvidence(ctx, store.ListEvidenceParams{FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return nil, fmt.Errorf("listing evidence: %w", err)
	}
	out := make([]Evidence, 0, len(rows))
	for _, r := range rows {
		out = append(out, evidenceOf(r.ID, r.Number, r.Position, r.Caption, r.PreviewStatus, r.Width, r.Height, r.Version,
			r.CreatedAt, r.Filename, r.ContentType, r.SizeBytes, r.Sha256, r.CreatedBy, r.UploaderName))
	}
	return out, nil
}

func getEvidence(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, fid, vid id.ID) (Evidence, error) {
	r, err := q.GetEvidence(ctx, store.GetEvidenceParams{ID: vid, FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Evidence{}, ErrNotFound
	}
	if err != nil {
		return Evidence{}, fmt.Errorf("reading evidence: %w", err)
	}
	return evidenceOf(r.ID, r.Number, r.Position, r.Caption, r.PreviewStatus, r.Width, r.Height, r.Version,
		r.CreatedAt, r.Filename, r.ContentType, r.SizeBytes, r.Sha256, r.CreatedBy, r.UploaderName), nil
}

// UploadEvidence stores a file of exactly size bytes as new evidence of a
// finding. Like Upload, it reserves the size first. A PNG, JPEG, GIF or
// WebP file additionally gets a rendition (imaging): decoded from the
// stored blob and encoded again, its size reserved as well. A file that is
// no such image, too large or broken is kept without a preview. The
// evidence, both files and the audit event are committed together.
func (s *Service) UploadEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, name string,
	size int64, body io.Reader,
) (Evidence, error) {
	filename, ok := CleanFilename(name)
	if !ok {
		return Evidence{}, &FieldError{Field: "filename", Reason: ReasonInvalid}
	}
	if size < 0 || size > s.maxBytes {
		return Evidence{}, ErrTooLarge
	}
	if err := checkFinding(ctx, s.q, sc, eid, fid); err != nil {
		return Evidence{}, err
	}
	res, err := s.reserve(ctx, sc, eid, size, false, func(q *store.Queries) error {
		_, err := lockEvidenceRoom(ctx, q, eid, fid)
		return err
	})
	if err != nil {
		return Evidence{}, err
	}
	defer s.release(ctx, res)

	orig, err := s.store(ctx, body, size)
	if err != nil {
		return Evidence{}, err
	}
	blobs := []id.ID{orig.id}
	committed := false
	defer func() {
		if !committed {
			s.RemoveBlobs(ctx, blobs, "evidence upload not committed")
		}
	}()

	preview, rend, err := s.preview(ctx, sc, res, orig)
	if err != nil {
		return Evidence{}, err
	}
	if preview != nil {
		blobs = append(blobs, preview.id)
	}

	var out Evidence
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		// The finding may have been deleted while the body streamed.
		room, err := lockEvidenceRoom(ctx, q, eid, fid)
		if err != nil {
			return err
		}
		total := size
		if preview != nil {
			total += preview.size
		}
		if err := s.settle(ctx, q, res, total); err != nil {
			return err
		}
		number := room.seq + 1
		if number > markdown.MaxEvidenceNumber {
			return ErrTooMany
		}
		if err := q.NextEvidenceNumber(ctx, store.NextEvidenceNumberParams{ID: fid, EngagementID: eid}); err != nil {
			return fmt.Errorf("numbering evidence: %w", err)
		}
		position, err := nextPosition(ctx, q, eid, fid, room)
		if err != nil {
			return err
		}
		vid, err := id.New()
		if err != nil {
			return err
		}
		ev := store.CreateEvidenceParams{
			ID: vid, EngagementID: eid, FindingID: fid, Number: number, Position: position,
			PreviewStatus: string(rend.status), CreatedBy: a.UserID,
		}
		if preview != nil {
			ev.Width = sql.NullInt32{Int32: int32(rend.width), Valid: true}   //nolint:gosec // G115: ≤ imaging limits.
			ev.Height = sql.NullInt32{Int32: int32(rend.height), Valid: true} //nolint:gosec // G115: ≤ imaging limits.
		}
		if err := q.CreateEvidence(ctx, ev); err != nil {
			return fmt.Errorf("creating evidence: %w", err)
		}
		if err := addEditor(ctx, q, eid, fid, a.UserID); err != nil {
			return err
		}
		owned := func(p *store.CreateAttachmentParams) { p.EvidenceID = id.NullID{ID: vid, Valid: true} }
		if err := q.CreateAttachment(ctx, orig.params(eid, PurposeEvidence, filename, a.UserID, owned)); err != nil {
			return fmt.Errorf("storing file metadata: %w", err)
		}
		details := map[string]string{
			"purpose": PurposeEvidence, "finding_id": fid.String(), "evidence_id": vid.String(),
			"number": strconv.FormatUint(uint64(number), 10), "file_id": orig.id.String(),
			"size": strconv.FormatInt(size, 10), "content_type": orig.contentType, "preview": string(rend.status),
		}
		if preview != nil {
			if err := q.CreateAttachment(ctx, preview.params(eid, PurposeEvidencePreview, previewName(preview.contentType), a.UserID, owned)); err != nil {
				return fmt.Errorf("storing preview metadata: %w", err)
			}
			details["preview_file_id"], details["preview_size"] = preview.id.String(), strconv.FormatInt(preview.size, 10)
		}
		record(a.Event(audit.ActionFileUpload, audit.OutcomeSuccess, eid, details))
		out, err = getEvidence(ctx, q, sc, eid, fid, vid)
		return err
	})
	if err != nil {
		return Evidence{}, err
	}
	committed = true
	return out, nil
}

// renditionResult is what preview found out about an uploaded file.
type renditionResult struct {
	status        imaging.Status
	width, height int
}

// preview makes and stores the rendition of an image. Its size is added to
// the upload's reservation before it is written.
func (s *Service) preview(ctx context.Context, sc policy.InternalScope, res *reservation, orig storedBlob) (*storedBlob, renditionResult, error) {
	if !imaging.Supported(orig.contentType) {
		return nil, renditionResult{status: imaging.StatusNotImage}, nil
	}
	rctx, cancel := context.WithTimeout(ctx, RenderWait)
	r, st, err := s.images.Render(rctx, orig.contentType, func() (io.ReadCloser, error) { return s.openBlob(ctx, orig) })
	cancel()
	switch {
	case err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded):
		return nil, renditionResult{}, ErrBusy
	case err != nil:
		return nil, renditionResult{}, fmt.Errorf("making preview: %w", err)
	case st != imaging.StatusAvailable:
		return nil, renditionResult{status: st}, nil
	}
	if err := s.grow(ctx, sc, res, int64(len(r.Data))); err != nil {
		return nil, renditionResult{}, err
	}
	b, err := s.store(ctx, bytes.NewReader(r.Data), int64(len(r.Data)))
	if err != nil {
		return nil, renditionResult{}, err
	}
	if b.contentType != r.ContentType {
		// The rendition is our own encoding; anything else is a bug.
		s.RemoveBlobs(ctx, []id.ID{b.id}, "preview type mismatch")
		return nil, renditionResult{}, fmt.Errorf("preview detected as %q, encoded as %q", b.contentType, r.ContentType)
	}
	return &b, renditionResult{status: st, width: r.Width, height: r.Height}, nil
}

func previewName(contentType string) string {
	if contentType == imaging.TypeJPEG {
		return "preview.jpg"
	}
	return "preview.png"
}

// evidenceRoom is the locked finding with its evidence count.
type evidenceRoom struct {
	finding     store.LockFindingEvidenceRow
	seq         uint32
	count       int64
	maxPosition int64
}

// lockEvidenceRoom locks the finding and fails if it is not a draft or has
// MaxEvidence pieces of evidence. The engagement must be locked in q's
// transaction.
func lockEvidenceRoom(ctx context.Context, q *store.Queries, eid, fid id.ID) (evidenceRoom, error) {
	f, err := lockDraft(ctx, q, eid, fid)
	if err != nil {
		return evidenceRoom{}, err
	}
	c, err := q.CountEvidence(ctx, store.CountEvidenceParams{FindingID: fid, EngagementID: eid})
	if err != nil {
		return evidenceRoom{}, fmt.Errorf("counting evidence: %w", err)
	}
	if c.N >= MaxEvidence {
		return evidenceRoom{}, ErrTooMany
	}
	return evidenceRoom{finding: f, seq: f.EvidenceSeq, count: c.N, maxPosition: c.MaxPosition}, nil
}

// nextPosition puts new evidence last, compacting the positions first when
// they ran out (after many deletions).
func nextPosition(ctx context.Context, q *store.Queries, eid, fid id.ID, room evidenceRoom) (uint16, error) {
	if room.count == 0 {
		return 0, nil
	}
	if room.maxPosition < maxPosition {
		return uint16(room.maxPosition + 1), nil //nolint:gosec // G115: < maxPosition.
	}
	ids, err := q.ListEvidenceOrder(ctx, store.ListEvidenceOrderParams{FindingID: fid, EngagementID: eid})
	if err != nil {
		return 0, fmt.Errorf("reading evidence order: %w", err)
	}
	if err := setOrder(ctx, q, eid, ids); err != nil {
		return 0, err
	}
	return uint16(len(ids)), nil //nolint:gosec // G115: ≤ MaxEvidence.
}

func setOrder(ctx context.Context, q *store.Queries, eid id.ID, ids []id.ID) error {
	for i, vid := range ids {
		if err := q.UpdateEvidencePosition(ctx, store.UpdateEvidencePositionParams{
			Position: uint16(i),
			ID:       vid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("ordering evidence: %w", err)
		}
	}
	return nil
}

// OpenEvidence opens the original file of evidence for download (recorded
// best-effort like every download) or, with preview, its rendition for
// inline display (not recorded). Evidence without a rendition
// has no preview: ErrNotFound.
func (s *Service) OpenEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, vid id.ID, preview bool) (*Download, error) {
	purpose := PurposeEvidence
	if preview {
		purpose = PurposeEvidencePreview
	}
	r, err := s.q.GetEvidenceFile(ctx, store.GetEvidenceFileParams{
		EvidenceID: vid, FindingID: fid, EngagementID: eid, Purpose: purpose, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading evidence file: %w", err)
	}
	f := File{
		ID: r.ID, Filename: r.Filename, ContentType: r.ContentType, Size: int64(r.SizeBytes), //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
		SHA256: r.Sha256, UploadedBy: r.UploadedBy, UploaderName: r.UploaderName, CreatedAt: r.CreatedAt,
	}
	d, err := s.open(ctx, f, r.KeyID, r.WrappedDek)
	if err != nil {
		return nil, err
	}
	if !preview {
		s.audit.Record(ctx, a.Event(audit.ActionFileDownload, audit.OutcomeSuccess, eid, map[string]string{
			"purpose": PurposeEvidence, "finding_id": fid.String(), "evidence_id": vid.String(), "file_id": r.ID.String(),
		}))
	}
	return d, nil
}

// CleanCaption validates a caption: one line of at most MaxCaption
// characters (validate.Line); empty is allowed.
func CleanCaption(s string) (string, error) {
	c, ok := validate.Line(s, 0, MaxCaption)
	if !ok {
		reason := ReasonInvalid
		// c is empty on failure: measure the trimmed input.
		if t := strings.TrimSpace(s); utf8.ValidString(t) && !strings.ContainsAny(t, "\r\n") && utf8.RuneCountInString(t) > MaxCaption {
			reason = ReasonTooLong
		}
		return "", &FieldError{Field: "caption", Reason: reason}
	}
	return c, nil
}

// UpdateEvidence sets the caption of evidence last read at version.
func (s *Service) UpdateEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, vid id.ID, version uint32,
	caption string,
) (Evidence, error) {
	c, err := CleanCaption(caption)
	if err != nil {
		return Evidence{}, err
	}
	var out Evidence
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if _, err := lockDraft(ctx, q, eid, fid); err != nil {
			return err
		}
		ev, err := lockEvidence(ctx, q, eid, fid, vid, version)
		if err != nil {
			return err
		}
		if ev.Caption != c {
			if err := q.UpdateEvidenceCaption(ctx, store.UpdateEvidenceCaptionParams{Caption: c, ID: vid, EngagementID: eid}); err != nil {
				return fmt.Errorf("updating evidence: %w", err)
			}
			if err := addEditor(ctx, q, eid, fid, a.UserID); err != nil {
				return err
			}
			record(a.Event(audit.ActionEvidenceUpdate, audit.OutcomeSuccess, eid, map[string]string{
				"finding_id": fid.String(), "evidence_id": vid.String(), "changed": "caption",
			}))
		}
		out, err = getEvidence(ctx, q, sc, eid, fid, vid)
		return err
	})
	return out, err
}

// ReorderEvidence puts the evidence of a finding in the given order, which
// must list each of its pieces exactly once. Reordering does not change
// the evidence's versions.
func (s *Service) ReorderEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, order []id.ID) ([]Evidence, error) {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if _, err := lockDraft(ctx, q, eid, fid); err != nil {
			return err
		}
		current, err := q.ListEvidenceOrder(ctx, store.ListEvidenceOrderParams{FindingID: fid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("reading evidence order: %w", err)
		}
		if !samePieces(current, order) {
			return &FieldError{Field: "order", Reason: ReasonMismatch}
		}
		if slices.Equal(current, order) {
			return nil
		}
		if err := setOrder(ctx, q, eid, order); err != nil {
			return err
		}
		if err := addEditor(ctx, q, eid, fid, a.UserID); err != nil {
			return err
		}
		record(a.Event(audit.ActionEvidenceUpdate, audit.OutcomeSuccess, eid, map[string]string{
			"finding_id": fid.String(), "changed": "order",
		}))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.ListEvidence(ctx, sc, eid, fid)
}

// samePieces reports whether order is a permutation of current.
func samePieces(current, order []id.ID) bool {
	if len(current) != len(order) {
		return false
	}
	seen := make(map[id.ID]bool, len(order))
	for _, v := range order {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	for _, v := range current {
		if !seen[v] {
			return false
		}
	}
	return true
}

// DeleteEvidence deletes evidence last read at version with its files.
// Evidence that the finding's Markdown references cannot be deleted
// (ErrEvidenceReferenced): a report would point at nothing.
func (s *Service) DeleteEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, vid id.ID, version uint32) error {
	var files []id.ID
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		f, err := lockDraft(ctx, q, eid, fid)
		if err != nil {
			return err
		}
		ev, err := lockEvidence(ctx, q, eid, fid, vid, version)
		if err != nil {
			return err
		}
		refs, err := FindingEvidenceRefs(ctx, sc.UserID, f.Docs, f.DocsVersion, f.Description, f.Impact, f.Recommendation, f.Refs)
		if err != nil {
			return err
		}
		if slices.Contains(refs, int(ev.Number)) {
			return ErrEvidenceReferenced
		}
		rows, err := q.ListEvidenceAttachments(ctx, store.ListEvidenceAttachmentsParams{EvidenceID: id.NullID{ID: vid, Valid: true}, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("listing evidence files: %w", err)
		}
		if err := q.DeleteEvidence(ctx, store.DeleteEvidenceParams{ID: vid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting evidence: %w", err)
		}
		if err := addEditor(ctx, q, eid, fid, a.UserID); err != nil {
			return err
		}
		details := map[string]string{
			"purpose": PurposeEvidence, "finding_id": fid.String(), "evidence_id": vid.String(),
			"number": strconv.FormatUint(uint64(ev.Number), 10),
		}
		for _, r := range rows {
			files = append(files, r.ID)
			if r.Purpose == PurposeEvidencePreview {
				details["preview_file_id"] = r.ID.String()
				continue
			}
			details["file_id"], details["size"], details["content_type"] = r.ID.String(), strconv.FormatUint(r.SizeBytes, 10), r.ContentType
		}
		record(a.Event(audit.ActionFileDelete, audit.OutcomeSuccess, eid, details))
		return nil
	})
	if err != nil {
		return err
	}
	s.RemoveBlobs(ctx, files, "evidence deleted")
	return nil
}

// findingDocs has the JSON shape of the stored document trees of a
// finding (findings.Docs).
type findingDocs struct {
	Description    markdown.Node `json:"description"`
	Impact         markdown.Node `json:"impact"`
	Recommendation markdown.Node `json:"recommendation"`
	References     markdown.Node `json:"references"`
}

// FindingEvidenceRefs returns the evidence numbers a finding's Markdown
// references: from the stored trees when they have the current format,
// otherwise parsed again from the sources on behalf of user.
func FindingEvidenceRefs(ctx context.Context, user id.ID, docs json.RawMessage, docsVersion uint16,
	description, impact, recommendation, references string,
) ([]int, error) {
	var d findingDocs
	if docsVersion != markdown.Version || json.Unmarshal(docs, &d) != nil {
		for _, f := range []struct {
			src string
			dst *markdown.Node
		}{
			{description, &d.Description}, {impact, &d.Impact}, {recommendation, &d.Recommendation}, {references, &d.References},
		} {
			n, err := markdown.ParseFor(ctx, user.String(), f.src)
			if err != nil {
				return nil, err
			}
			*f.dst = n
		}
	}
	var out []int
	for _, n := range []markdown.Node{d.Description, d.Impact, d.Recommendation, d.References} {
		out = append(out, markdown.EvidenceRefs(n)...)
	}
	return out, nil
}

func checkFinding(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, fid id.ID) error {
	_, err := q.CheckFinding(ctx, store.CheckFindingParams{ID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading finding: %w", err)
	}
	return nil
}

// lockDraft locks the finding whose evidence changes and fails unless it is
// a draft.
func lockDraft(ctx context.Context, q *store.Queries, eid, fid id.ID) (store.LockFindingEvidenceRow, error) {
	f, err := q.LockFindingEvidence(ctx, store.LockFindingEvidenceParams{ID: fid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrNotFound
	}
	if err != nil {
		return f, fmt.Errorf("locking finding: %w", err)
	}
	if f.Status != findingDraft {
		return f, ErrFindingLocked
	}
	return f, nil
}

func lockEvidence(ctx context.Context, q *store.Queries, eid, fid, vid id.ID, version uint32) (store.LockEvidenceRow, error) {
	ev, err := q.LockEvidence(ctx, store.LockEvidenceParams{ID: vid, FindingID: fid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return ev, ErrNotFound
	}
	if err != nil {
		return ev, fmt.Errorf("locking evidence: %w", err)
	}
	if ev.Version != version {
		return ev, ErrVersionMismatch
	}
	return ev, nil
}
