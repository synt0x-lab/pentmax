package server

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// FileAdmin manages the files of engagements (attachments.Service): the
// general files and the documents of authorizations, each reached through
// its owner. Every method takes the caller's query scope.
type FileAdmin interface {
	List(ctx context.Context, sc policy.InternalScope, eid id.ID, o attachments.Owner) ([]attachments.File, error)
	Upload(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o attachments.Owner, name string,
		size int64, body io.Reader) (attachments.File, error)
	Open(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o attachments.Owner, fid id.ID) (*attachments.Download, error)
	Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o attachments.Owner, fid id.ID) error
	MaxBytes() int64
}

// noFiles is used without a database (unit tests): no engagements exist.
type noFiles struct{}

func (noFiles) List(context.Context, policy.InternalScope, id.ID, attachments.Owner) ([]attachments.File, error) {
	return nil, attachments.ErrNotFound
}

func (noFiles) Upload(context.Context, policy.InternalScope, audit.Actor, id.ID, attachments.Owner, string, int64, io.Reader) (attachments.File, error) {
	return attachments.File{}, attachments.ErrNotFound
}

func (noFiles) Open(context.Context, policy.InternalScope, audit.Actor, id.ID, attachments.Owner, id.ID) (*attachments.Download, error) {
	return nil, attachments.ErrNotFound
}

func (noFiles) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, attachments.Owner, id.ID) error {
	return attachments.ErrNotFound
}

func (noFiles) MaxBytes() int64 { return 0 }

// Upload routes: the only API routes whose body is not JSON. The
// middleware exempts them from the JSON rule and from server.max_body_bytes;
// the handler applies uploads.max_bytes instead.
const (
	patternFileUpload     = "POST /api/internal/engagements/{id}/files"
	patternDocumentUpload = "POST /api/internal/engagements/{id}/authorizations/{authorizationId}/documents"
	patternEvidenceUpload = "POST /api/internal/engagements/{id}/findings/{findingId}/evidence"
	// patternRetestEvidenceUpload uploads evidence of a retest result.
	patternRetestEvidenceUpload = "POST /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence"
)

// rawUploadPatterns are the upload routes.
var rawUploadPatterns = []string{
	patternFileUpload, patternDocumentUpload, patternEvidenceUpload, patternRetestEvidenceUpload, patternReportTemplateUpload,
	patternReportTemplateNew, patternImportUpload,
}

// rawBodyRoutes only matches requests against the upload patterns with the
// router's own matching rules; it never serves them.
var rawBodyRoutes = func() *http.ServeMux {
	m := http.NewServeMux() // nosemgrep: pentmax.go.route-outside-registry
	for _, p := range rawUploadPatterns {
		m.Handle(p, http.NotFoundHandler())
	}
	return m
}()

// isRawUpload reports whether r is for a route that takes a raw
// application/octet-stream body.
func isRawUpload(r *http.Request) bool {
	_, pattern := rawBodyRoutes.Handler(r)
	return slices.Contains(rawUploadPatterns, pattern)
}

func isOctetStream(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "application/octet-stream"
}

// downloadCSP is the policy of file downloads. A download is never a
// document, but if a browser renders one anyway (e.g. opened from the
// downloads list), it runs sandboxed with nothing allowed.
const downloadCSP = "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// downloadTypes are the detected media types sent as such; everything else
// is sent as application/octet-stream. All of them are delivered as
// attachments regardless.
var downloadTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true, "image/bmp": true,
	"application/pdf": true, "application/zip": true, "application/x-gzip": true,
	"text/plain; charset=utf-8": true,
	// Only report DOCX files have it, set by the render job:
	// sniffing never yields it.
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document": true,
}

// filesAPI implements /engagements/{id}/files. Every route is open to
// internal users; the service limits them to engagements within their
// scope, so admins and the engagement's team may manage its files.
type filesAPI struct {
	files FileAdmin
	// timeout replaces the server's read/write timeouts for transfers.
	timeout time.Duration
	log     *slog.Logger
}

func (a *filesAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	files, err := a.files.List(r.Context(), sc, eid, attachments.EngagementFiles())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.FileList{Items: make([]internalapi.EngagementFile, 0, len(files)), MaxBytes: a.files.MaxBytes()}
	for _, f := range files {
		out.Items = append(out.Items, apiFile(f))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *filesAPI) upload(w http.ResponseWriter, r *http.Request, eid id.ID, o attachments.Owner, name string) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	switch {
	case r.ContentLength < 0:
		writeProblem(w, r, http.StatusLengthRequired, "The upload needs a Content-Length.")
		return
	case r.ContentLength > a.files.MaxBytes():
		writeProblem(w, r, http.StatusRequestEntityTooLarge, "The file is larger than the upload limit.")
		return
	}
	a.extendDeadlines(w)
	body := http.MaxBytesReader(w, r.Body, a.files.MaxBytes())
	f, err := a.files.Upload(r.Context(), sc, actorOf(r), eid, o, name, r.ContentLength, body)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, apiFile(f))
}

func (a *filesAPI) delete(w http.ResponseWriter, r *http.Request, eid id.ID, o attachments.Owner, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.files.Delete(r.Context(), sc, actorOf(r), eid, o, fid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *filesAPI) download(w http.ResponseWriter, r *http.Request, eid id.ID, o attachments.Owner, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	d, err := a.files.Open(r.Context(), sc, actorOf(r), eid, o, fid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.send(w, r, d)
}

// send writes an opened file as a download and closes it.
func (a *filesAPI) send(w http.ResponseWriter, r *http.Request, d *attachments.Download) {
	defer func() { _ = d.Close() }()

	h := w.Header()
	ct := d.ContentType
	if !downloadTypes[ct] {
		ct = "application/octet-stream"
	}
	h.Set("Content-Type", ct)
	h.Set("Content-Length", strconv.FormatInt(d.Size, 10))
	h.Set("Content-Disposition", contentDisposition(d.Filename))
	h.Set("Content-Security-Policy", downloadCSP)
	a.extendDeadlines(w)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.Copy(w, d); err != nil {
		// Headers are out: abort the connection, so that the client sees
		// a failed transfer instead of a short file.
		a.log.ErrorContext(r.Context(), "file download aborted", slog.String("file_id", d.ID.String()), slog.String("error", err.Error()))
		panic(http.ErrAbortHandler)
	}
}

// extendDeadlines gives a transfer uploads.timeout instead of the server's
// read and write timeouts, which are sized for small JSON requests.
func (a *filesAPI) extendDeadlines(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(a.timeout)
	if err := rc.SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		a.log.Warn("extending the read deadline failed", slog.String("error", err.Error()))
	}
	if err := rc.SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		a.log.Warn("extending the write deadline failed", slog.String("error", err.Error()))
	}
}

// contentDisposition builds an attachment header with an ASCII fallback
// name and the exact name in RFC 8187 encoding (RFC 6266). Stored names
// contain no control characters (attachments.CleanFilename).
func contentDisposition(name string) string {
	var ascii strings.Builder
	for _, r := range name {
		switch {
		case r == '"' || r == '\\' || r == '%' || r < 0x20 || r > 0x7e:
			ascii.WriteByte('_')
		default:
			ascii.WriteRune(r)
		}
	}
	return `attachment; filename="` + ascii.String() + `"; filename*=UTF-8''` + rfc8187(name)
}

// rfc8187 percent-encodes everything but attr-chars.
func rfc8187(s string) string {
	const attrChar = "!#$&+-.^_`|~"
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte(attrChar, c) >= 0:
			b.WriteByte(c)
		default:
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

// writeError maps attachment errors to problem responses with fixed texts.
func (a *filesAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *attachments.FieldError
	var mbe *http.MaxBytesError
	var qe *attachments.QuotaError
	switch {
	case errors.As(err, &qe):
		quotaProblem(w, r, qe)
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "The file name is not valid.",
		})
	case errors.As(err, &mbe), errors.Is(err, attachments.ErrTooLarge):
		writeProblem(w, r, http.StatusRequestEntityTooLarge, "The file is larger than the upload limit.")
	case errors.Is(err, attachments.ErrIncomplete):
		writeProblemCode(w, r, http.StatusBadRequest, codeIncompleteUpload, "The upload did not match its declared length.")
	case errors.Is(err, attachments.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, attachments.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyFiles, "The maximum number of files is reached.")
	case errors.Is(err, attachments.ErrUnavailable):
		writeProblemCode(w, r, http.StatusInternalServerError, codeFileUnavailable, "The file cannot be read.")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		// The client went away or the request ran out of time: not a server
		// error worth an alert (hardening guide, monitoring).
		writeProblem(w, r, http.StatusServiceUnavailable, "")
	default:
		a.log.ErrorContext(r.Context(), "file operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func apiFile(f attachments.File) internalapi.EngagementFile {
	return internalapi.EngagementFile{
		Id: f.ID, Filename: f.Filename, ContentType: f.ContentType, Size: f.Size, Sha256: hex.EncodeToString(f.SHA256),
		UploadedBy: f.UploadedBy, UploaderName: f.UploaderName, CreatedAt: f.CreatedAt,
	}
}
