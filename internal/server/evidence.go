package server

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/imaging"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// EvidenceAdmin manages the evidence of findings and reports the storage
// of engagements (attachments.Service). Every method
// takes the caller's query scope.
type EvidenceAdmin interface {
	ListEvidence(ctx context.Context, sc policy.InternalScope, eid, fid id.ID) ([]attachments.Evidence, error)
	UploadEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, name string,
		size int64, body io.Reader) (attachments.Evidence, error)
	OpenEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, vid id.ID, preview bool) (*attachments.Download, error)
	UpdateEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, vid id.ID, version uint32,
		caption string) (attachments.Evidence, error)
	ReorderEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, order []id.ID) ([]attachments.Evidence, error)
	DeleteEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, vid id.ID, version uint32) error

	// The evidence of retest results.
	ListRetestEvidence(ctx context.Context, sc policy.InternalScope, eid, rid, fid id.ID) ([]attachments.Evidence, error)
	UploadRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid id.ID, name string,
		size int64, body io.Reader) (attachments.Evidence, error)
	OpenRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid, vid id.ID, preview bool) (*attachments.Download, error)
	UpdateRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid, vid id.ID, version uint32,
		caption string) (attachments.Evidence, error)
	DeleteRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid, vid id.ID, version uint32) error

	Storage(ctx context.Context, sc policy.InternalScope, eid id.ID) (attachments.Usage, error)
}

// noEvidence is used without a database (unit tests): no engagements exist.
type noEvidence struct{}

func (noEvidence) ListEvidence(context.Context, policy.InternalScope, id.ID, id.ID) ([]attachments.Evidence, error) {
	return nil, attachments.ErrNotFound
}

func (noEvidence) UploadEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, string, int64, io.Reader) (attachments.Evidence, error) {
	return attachments.Evidence{}, attachments.ErrNotFound
}

func (noEvidence) OpenEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, bool) (*attachments.Download, error) {
	return nil, attachments.ErrNotFound
}

func (noEvidence) UpdateEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, uint32, string) (attachments.Evidence, error) {
	return attachments.Evidence{}, attachments.ErrNotFound
}

func (noEvidence) ReorderEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, []id.ID) ([]attachments.Evidence, error) {
	return nil, attachments.ErrNotFound
}

func (noEvidence) DeleteEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, uint32) error {
	return attachments.ErrNotFound
}

func (noEvidence) ListRetestEvidence(context.Context, policy.InternalScope, id.ID, id.ID, id.ID) ([]attachments.Evidence, error) {
	return nil, attachments.ErrNotFound
}

func (noEvidence) UploadRetestEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, string, int64,
	io.Reader,
) (attachments.Evidence, error) {
	return attachments.Evidence{}, attachments.ErrNotFound
}

func (noEvidence) OpenRetestEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, id.ID, bool) (*attachments.Download, error) {
	return nil, attachments.ErrNotFound
}

func (noEvidence) UpdateRetestEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, id.ID, uint32,
	string,
) (attachments.Evidence, error) {
	return attachments.Evidence{}, attachments.ErrNotFound
}

func (noEvidence) DeleteRetestEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, id.ID, uint32) error {
	return attachments.ErrNotFound
}

func (noEvidence) Storage(context.Context, policy.InternalScope, id.ID) (attachments.Usage, error) {
	return attachments.Usage{}, attachments.ErrNotFound
}

// previewCSP is the policy of evidence previews: an image shown by an
// <img> of the SPA. If a browser opens the preview URL directly, the image
// is the document, sandboxed with nothing allowed but itself.
const previewCSP = "sandbox; default-src 'none'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// previewTypes are the only media types a preview is served as: the
// encodings imaging produces.
var previewTypes = map[string]bool{imaging.TypePNG: true, imaging.TypeJPEG: true}

// imageBusyRetry is the Retry-After of 503 image_busy, in seconds.
const imageBusyRetry = 30

// codes of evidence and quota problems.
const (
	codeQuotaExceeded      = "quota_exceeded"
	codeEvidenceReferenced = "evidence_referenced"
	codeImageBusy          = "image_busy"
)

// evidenceAPI implements the evidence routes of findings and the storage
// route of engagements. Every route is open to internal users; the service
// limits them to engagements within their scope.
type evidenceAPI struct {
	evidence EvidenceAdmin
	files    *filesAPI
	log      *slog.Logger
}

func (a *evidenceAPI) list(w http.ResponseWriter, r *http.Request, eid, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	items, err := a.evidence.ListEvidence(r.Context(), sc, eid, fid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.apiList(items))
}

func (a *evidenceAPI) apiList(items []attachments.Evidence) internalapi.EvidenceList {
	out := internalapi.EvidenceList{Items: make([]internalapi.Evidence, 0, len(items)), MaxBytes: a.files.files.MaxBytes()}
	for _, e := range items {
		out.Items = append(out.Items, apiEvidence(e))
	}
	return out
}

func (a *evidenceAPI) upload(w http.ResponseWriter, r *http.Request, eid, fid id.ID, name string) {
	a.receive(w, r, func(sc policy.InternalScope, body io.Reader) (attachments.Evidence, error) {
		return a.evidence.UploadEvidence(r.Context(), sc, actorOf(r), eid, fid, name, r.ContentLength, body)
	})
}

// receive checks the length of an evidence upload and stores its body with
// store.
func (a *evidenceAPI) receive(w http.ResponseWriter, r *http.Request,
	store func(sc policy.InternalScope, body io.Reader) (attachments.Evidence, error),
) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	maxBytes := a.files.files.MaxBytes()
	switch {
	case r.ContentLength < 0:
		writeProblem(w, r, http.StatusLengthRequired, "The upload needs a Content-Length.")
		return
	case r.ContentLength > maxBytes:
		writeProblem(w, r, http.StatusRequestEntityTooLarge, "The file is larger than the upload limit.")
		return
	}
	a.files.extendDeadlines(w)
	body := http.MaxBytesReader(w, r.Body, maxBytes)
	e, err := store(sc, body)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, e.Version)
	writeJSON(w, http.StatusCreated, apiEvidence(e))
}

func (a *evidenceAPI) update(w http.ResponseWriter, r *http.Request, eid, fid, vid id.ID, ifMatch *string) {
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
	e, err := a.evidence.UpdateEvidence(r.Context(), sc, actorOf(r), eid, fid, vid, version, req.Caption)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, e.Version)
	writeJSON(w, http.StatusOK, apiEvidence(e))
}

func (a *evidenceAPI) reorder(w http.ResponseWriter, r *http.Request, eid, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.EvidenceOrder
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Order) > attachments.MaxEvidence {
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "order", Reason: attachments.ReasonMismatch,
			Detail: "The order does not list exactly the finding's evidence.",
		})
		return
	}
	items, err := a.evidence.ReorderEvidence(r.Context(), sc, actorOf(r), eid, fid, req.Order)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.apiList(items))
}

func (a *evidenceAPI) delete(w http.ResponseWriter, r *http.Request, eid, fid, vid id.ID, ifMatch *string) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	if err := a.evidence.DeleteEvidence(r.Context(), sc, actorOf(r), eid, fid, vid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *evidenceAPI) download(w http.ResponseWriter, r *http.Request, eid, fid, vid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	d, err := a.evidence.OpenEvidence(r.Context(), sc, actorOf(r), eid, fid, vid, false)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.files.send(w, r, d)
}

// preview serves the re-encoded rendition inline. It is the only response
// of pentmax that shows uploaded content as content: only
// pentmax's own PNG or JPEG encoding, with nosniff and a sandbox policy.
func (a *evidenceAPI) preview(w http.ResponseWriter, r *http.Request, eid, fid, vid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	d, err := a.evidence.OpenEvidence(r.Context(), sc, actorOf(r), eid, fid, vid, true)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.servePreview(w, r, d)
}

// servePreview sends an opened rendition inline and closes it.
func (a *evidenceAPI) servePreview(w http.ResponseWriter, r *http.Request, d *attachments.Download) {
	defer func() { _ = d.Close() }()
	if !previewTypes[d.ContentType] {
		// Renditions are encoded by pentmax; anything else is never served.
		a.log.ErrorContext(r.Context(), "evidence preview of unexpected type", slog.String("file_id", d.ID.String()))
		writeProblemCode(w, r, http.StatusInternalServerError, codeFileUnavailable, "The file cannot be read.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", d.ContentType)
	h.Set("Content-Length", strconv.FormatInt(d.Size, 10))
	h.Set("Content-Disposition", "inline")
	h.Set("Content-Security-Policy", previewCSP)
	// Same-origin <img> only: another site cannot embed it.
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.Copy(w, d); err != nil {
		a.log.ErrorContext(r.Context(), "evidence preview aborted", slog.String("file_id", d.ID.String()), slog.String("error", err.Error()))
		panic(http.ErrAbortHandler)
	}
}

func (a *evidenceAPI) storage(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	u, err := a.evidence.Storage(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, internalapi.StorageUsage{
		UsedBytes: u.Used, ReservedBytes: u.Reserved, QuotaBytes: u.Quota, MaxBytes: u.MaxFile,
	})
}

// writeError maps evidence errors to problem responses with fixed texts;
// file errors are shared with filesAPI.
func (a *evidenceAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *attachments.FieldError
	switch {
	case errors.As(err, &fe) && fe.Field != "filename":
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field is not valid.",
		})
	case errors.Is(err, attachments.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch, "The evidence was changed in the meantime.")
	case errors.Is(err, attachments.ErrEvidenceReferenced):
		writeProblemCode(w, r, http.StatusConflict, codeEvidenceReferenced,
			"The finding references this evidence. Remove the reference first.")
	case errors.Is(err, attachments.ErrFindingLocked):
		writeProblemCode(w, r, http.StatusConflict, codeFindingLocked, findingLockedDetail)
	case errors.Is(err, attachments.ErrRetestClosed):
		writeProblemCode(w, r, http.StatusConflict, codeRetestState, "The retest round is not in progress. Its evidence no longer changes.")
	case errors.Is(err, attachments.ErrBusy):
		w.Header().Set("Retry-After", strconv.Itoa(imageBusyRetry))
		writeProblemCode(w, r, http.StatusServiceUnavailable, codeImageBusy, "Image processing is busy. Try again shortly.")
	default:
		a.files.writeError(w, r, err)
	}
}

func apiEvidence(e attachments.Evidence) internalapi.Evidence {
	out := internalapi.Evidence{
		Id: e.ID, Number: e.Number, Caption: e.Caption, Preview: internalapi.PreviewStatus(e.Preview),
		Filename: e.Filename, ContentType: e.ContentType, Size: e.Size, Sha256: hex.EncodeToString(e.SHA256),
		UploadedBy: e.UploadedBy, UploaderName: e.UploaderName, CreatedAt: e.CreatedAt, Version: int(e.Version),
	}
	if e.Preview == imaging.StatusAvailable {
		out.Width, out.Height = new(e.Width), new(e.Height)
	}
	return out
}

// quotaProblem answers an upload that would exceed the engagement's quota.
func quotaProblem(w http.ResponseWriter, r *http.Request, q *attachments.QuotaError) {
	writeProblemDetails(w, r, problem{
		Status: http.StatusConflict, Code: codeQuotaExceeded,
		Detail:    "The engagement's storage quota would be exceeded.",
		UsedBytes: &q.Used, NeededBytes: &q.Needed, QuotaBytes: &q.Quota,
	})
}
