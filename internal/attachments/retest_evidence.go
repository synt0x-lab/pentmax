package attachments

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// Retest evidence purposes: like the evidence of a finding, the
// uploaded file and its rendition, owned by the result of a retest round.
const (
	PurposeRetestEvidence        = "retest_evidence"
	PurposeRetestEvidencePreview = "retest_evidence_preview"
)

// MaxRetestEvidence bounds the evidence of one result.
const MaxRetestEvidence = 20

// ErrRetestClosed means the round is not in progress: the evidence of its
// results changes only while it is.
var ErrRetestClosed = errors.New("the retest round is not in progress")

// retestInProgress is the state of a round whose evidence may change
// (retest.StateInProgress).
const retestInProgress = "in_progress"

// ListRetestEvidence returns the evidence of the result of finding fid in
// round rid within the scope, by number.
func (s *Service) ListRetestEvidence(ctx context.Context, sc policy.InternalScope, eid, rid, fid id.ID) ([]Evidence, error) {
	if err := checkRetestResult(ctx, s.q, sc, eid, rid, fid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListRetestEvidence(ctx, store.ListRetestEvidenceParams{
		RetestID: rid, FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if err != nil {
		return nil, fmt.Errorf("listing retest evidence: %w", err)
	}
	out := make([]Evidence, 0, len(rows))
	for _, r := range rows {
		out = append(out, evidenceOf(r.ID, r.Number, 0, r.Caption, r.PreviewStatus, r.Width, r.Height, r.Version,
			r.CreatedAt, r.Filename, r.ContentType, r.SizeBytes, r.Sha256, r.CreatedBy, r.UploaderName))
	}
	return out, nil
}

func getRetestEvidence(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, rid, fid, vid id.ID) (Evidence, error) {
	r, err := q.GetRetestEvidence(ctx, store.GetRetestEvidenceParams{
		ID: vid, RetestID: rid, FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Evidence{}, ErrNotFound
	}
	if err != nil {
		return Evidence{}, fmt.Errorf("reading retest evidence: %w", err)
	}
	return evidenceOf(r.ID, r.Number, 0, r.Caption, r.PreviewStatus, r.Width, r.Height, r.Version,
		r.CreatedAt, r.Filename, r.ContentType, r.SizeBytes, r.Sha256, r.CreatedBy, r.UploaderName), nil
}

// UploadRetestEvidence stores a file of exactly size bytes as new evidence
// of the result of finding fid in round rid, like UploadEvidence: the size
// is reserved first, an image gets a rendition, and the evidence, its files
// and the audit event are committed together. The round must be in
// progress.
func (s *Service) UploadRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid id.ID, name string,
	size int64, body io.Reader,
) (Evidence, error) {
	filename, ok := CleanFilename(name)
	if !ok {
		return Evidence{}, &FieldError{Field: "filename", Reason: ReasonInvalid}
	}
	if size < 0 || size > s.maxBytes {
		return Evidence{}, ErrTooLarge
	}
	if err := checkRetestResult(ctx, s.q, sc, eid, rid, fid); err != nil {
		return Evidence{}, err
	}
	res, err := s.reserve(ctx, sc, eid, size, false, func(q *store.Queries) error {
		_, err := lockRetestEvidenceRoom(ctx, q, eid, rid, fid, true)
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
			s.RemoveBlobs(ctx, blobs, "retest evidence upload not committed")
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
		// The round may have closed while the body streamed.
		room, err := lockRetestEvidenceRoom(ctx, q, eid, rid, fid, true)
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
		number := room.EvidenceSeq + 1
		if number > markdown.MaxEvidenceNumber {
			return ErrTooMany
		}
		if err := q.NextRetestEvidenceNumber(ctx, store.NextRetestEvidenceNumberParams{RetestID: rid, FindingID: fid, EngagementID: eid}); err != nil {
			return fmt.Errorf("numbering retest evidence: %w", err)
		}
		vid, err := id.New()
		if err != nil {
			return err
		}
		ev := store.CreateRetestEvidenceParams{
			ID: vid, EngagementID: eid, RetestID: rid, FindingID: fid, Number: number,
			PreviewStatus: string(rend.status), CreatedBy: a.UserID,
		}
		if preview != nil {
			ev.Width = sql.NullInt32{Int32: int32(rend.width), Valid: true}   //nolint:gosec // G115: ≤ imaging limits.
			ev.Height = sql.NullInt32{Int32: int32(rend.height), Valid: true} //nolint:gosec // G115: ≤ imaging limits.
		}
		if err := q.CreateRetestEvidence(ctx, ev); err != nil {
			return fmt.Errorf("creating retest evidence: %w", err)
		}
		owned := func(p *store.CreateAttachmentParams) { p.RetestEvidenceID = id.NullID{ID: vid, Valid: true} }
		if err := q.CreateAttachment(ctx, orig.params(eid, PurposeRetestEvidence, filename, a.UserID, owned)); err != nil {
			return fmt.Errorf("storing file metadata: %w", err)
		}
		details := map[string]string{
			"purpose": PurposeRetestEvidence, "retest_id": rid.String(), "finding_id": fid.String(), "evidence_id": vid.String(),
			"number": strconv.FormatUint(uint64(number), 10), "file_id": orig.id.String(),
			"size": strconv.FormatInt(size, 10), "content_type": orig.contentType, "preview": string(rend.status),
		}
		if preview != nil {
			if err := q.CreateAttachment(ctx, preview.params(eid, PurposeRetestEvidencePreview, previewName(preview.contentType), a.UserID, owned)); err != nil {
				return fmt.Errorf("storing preview metadata: %w", err)
			}
			details["preview_file_id"], details["preview_size"] = preview.id.String(), strconv.FormatInt(preview.size, 10)
		}
		record(a.Event(audit.ActionFileUpload, audit.OutcomeSuccess, eid, details))
		out, err = getRetestEvidence(ctx, q, sc, eid, rid, fid, vid)
		return err
	})
	if err != nil {
		return Evidence{}, err
	}
	committed = true
	return out, nil
}

// OpenRetestEvidence opens the original file of retest evidence for
// download (recorded) or its rendition for inline display (not recorded),
// like OpenEvidence.
func (s *Service) OpenRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid, vid id.ID, preview bool) (*Download, error) {
	purpose := PurposeRetestEvidence
	if preview {
		purpose = PurposeRetestEvidencePreview
	}
	r, err := s.q.GetRetestEvidenceFile(ctx, store.GetRetestEvidenceFileParams{
		EvidenceID: vid, RetestID: rid, FindingID: fid, EngagementID: eid, Purpose: purpose, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading retest evidence file: %w", err)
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
			"purpose": PurposeRetestEvidence, "retest_id": rid.String(), "finding_id": fid.String(), "evidence_id": vid.String(),
			"file_id": r.ID.String(),
		}))
	}
	return d, nil
}

// UpdateRetestEvidence sets the caption of retest evidence last read at
// version. The round must be in progress.
func (s *Service) UpdateRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid, vid id.ID,
	version uint32, caption string,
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
		if _, err := lockRetestEvidenceRoom(ctx, q, eid, rid, fid, false); err != nil {
			return err
		}
		ev, err := lockRetestEvidence(ctx, q, eid, rid, fid, vid, version)
		if err != nil {
			return err
		}
		if ev.Caption != c {
			if err := q.UpdateRetestEvidenceCaption(ctx, store.UpdateRetestEvidenceCaptionParams{Caption: c, ID: vid, EngagementID: eid}); err != nil {
				return fmt.Errorf("updating retest evidence: %w", err)
			}
			record(a.Event(audit.ActionEvidenceUpdate, audit.OutcomeSuccess, eid, map[string]string{
				"purpose": PurposeRetestEvidence, "retest_id": rid.String(), "finding_id": fid.String(), "evidence_id": vid.String(),
				"changed": "caption",
			}))
		}
		out, err = getRetestEvidence(ctx, q, sc, eid, rid, fid, vid)
		return err
	})
	return out, err
}

// DeleteRetestEvidence deletes retest evidence last read at version with
// its files. Evidence the result's note references cannot be deleted
// (ErrEvidenceReferenced). The round must be in progress.
func (s *Service) DeleteRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid, vid id.ID, version uint32) error {
	var files []id.ID
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		room, err := lockRetestEvidenceRoom(ctx, q, eid, rid, fid, false)
		if err != nil {
			return err
		}
		ev, err := lockRetestEvidence(ctx, q, eid, rid, fid, vid, version)
		if err != nil {
			return err
		}
		refs, err := NoteEvidenceRefs(ctx, sc.UserID, room.Note)
		if err != nil {
			return err
		}
		if slices.Contains(refs, int(ev.Number)) {
			return ErrEvidenceReferenced
		}
		rows, err := q.ListRetestEvidenceAttachments(ctx, store.ListRetestEvidenceAttachmentsParams{
			RetestEvidenceID: id.NullID{ID: vid, Valid: true}, EngagementID: eid,
		})
		if err != nil {
			return fmt.Errorf("listing retest evidence files: %w", err)
		}
		if err := q.DeleteRetestEvidence(ctx, store.DeleteRetestEvidenceParams{ID: vid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting retest evidence: %w", err)
		}
		details := map[string]string{
			"purpose": PurposeRetestEvidence, "retest_id": rid.String(), "finding_id": fid.String(), "evidence_id": vid.String(),
			"number": strconv.FormatUint(uint64(ev.Number), 10),
		}
		for _, r := range rows {
			files = append(files, r.ID)
			if r.Purpose == PurposeRetestEvidencePreview {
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
	s.RemoveBlobs(ctx, files, "retest evidence deleted")
	return nil
}

// NoteEvidenceRefs returns the evidence numbers a Markdown note references,
// parsed on behalf of user.
func NoteEvidenceRefs(ctx context.Context, user id.ID, note string) ([]int, error) {
	if note == "" {
		return nil, nil
	}
	n, err := markdown.ParseFor(ctx, user.String(), note)
	if err != nil {
		return nil, err
	}
	return markdown.EvidenceRefs(n), nil
}

func checkRetestResult(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, rid, fid id.ID) error {
	_, err := q.CheckRetestResult(ctx, store.CheckRetestResultParams{
		RetestID: rid, FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading retest result: %w", err)
	}
	return nil
}

// lockRetestEvidenceRoom locks the result whose evidence changes and fails
// unless its round is in progress or, for an addition, when it has
// MaxRetestEvidence pieces. The engagement must be locked in q's
// transaction.
func lockRetestEvidenceRoom(ctx context.Context, q *store.Queries, eid, rid, fid id.ID, adding bool) (store.LockRetestEvidenceRoomRow, error) {
	r, err := q.LockRetestEvidenceRoom(ctx, store.LockRetestEvidenceRoomParams{RetestID: rid, FindingID: fid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("locking retest result: %w", err)
	}
	if string(r.State) != retestInProgress {
		return r, ErrRetestClosed
	}
	if adding {
		n, err := q.CountRetestEvidence(ctx, store.CountRetestEvidenceParams{RetestID: rid, FindingID: fid, EngagementID: eid})
		if err != nil {
			return r, fmt.Errorf("counting retest evidence: %w", err)
		}
		if n >= MaxRetestEvidence {
			return r, ErrTooMany
		}
	}
	return r, nil
}

func lockRetestEvidence(ctx context.Context, q *store.Queries, eid, rid, fid, vid id.ID, version uint32) (store.LockRetestEvidenceRow, error) {
	ev, err := q.LockRetestEvidence(ctx, store.LockRetestEvidenceParams{ID: vid, RetestID: rid, FindingID: fid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return ev, ErrNotFound
	}
	if err != nil {
		return ev, fmt.Errorf("locking retest evidence: %w", err)
	}
	if ev.Version != version {
		return ev, ErrVersionMismatch
	}
	return ev, nil
}
