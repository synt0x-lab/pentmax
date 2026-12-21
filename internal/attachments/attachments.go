// Package attachments stores files that belong to engagements: encrypted
// with storage's envelope encryption, kept in the configured backend under
// random names, with their metadata and wrapped keys in the database.
//
// Every request-driven function takes the caller's query scope:
// files of an engagement outside it do not exist. Every file
// has an Owner within its engagement (general files, or the documents of a
// testing authorization) and is reachable only through it. Files
// are immutable; they are uploaded, read and deleted, never changed.
package attachments

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/imaging"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

const (
	// PurposeEngagementFile marks general files of an engagement.
	PurposeEngagementFile = "engagement_file"
	// PurposeAuthorization marks documents of a testing authorization.
	PurposeAuthorization = "authorization"
	// PurposeReport marks the PDF of a report version,
	// stored by the render job and reachable through its version only.
	PurposeReport = "report"
	// PurposeReportDOCX marks the DOCX of a report version, stored with its PDF and reachable through its version only.
	PurposeReportDOCX = "report_docx"
	// MaxFiles bounds the general files of one engagement (and the list
	// response).
	MaxFiles = 1000
	// MaxDocuments bounds the documents of one authorization.
	MaxDocuments = 20
	// MaxFilename is the longest file name in characters.
	MaxFilename = 255
	// sniffLen is what http.DetectContentType looks at.
	sniffLen = 512
	// cleanupTimeout bounds removing a blob after a failed upload.
	cleanupTimeout = time.Minute
)

// Field error reasons.
const (
	ReasonInvalid = "invalid"
)

var (
	// ErrNotFound means there is no such engagement or file within the
	// caller's scope.
	ErrNotFound = errors.New("not found")
	// ErrTooLarge means the file exceeds uploads.max_bytes.
	ErrTooLarge = errors.New("the file is too large")
	// ErrTooMany means the engagement already has MaxFiles files.
	ErrTooMany = errors.New("the engagement has too many files")
	// ErrIncomplete means the request body did not match its declared
	// length (interrupted or malformed upload).
	ErrIncomplete = errors.New("the upload is incomplete")
	// ErrUnavailable means the file exists but cannot be read: the storage
	// backend lost or cannot deliver it, or its key is not configured. It
	// fails closed; details are logged by the service.
	ErrUnavailable = errors.New("the file cannot be read")
)

// FieldError rejects a request field.
type FieldError struct{ Field, Reason string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Reason }

// Owner is what a file belongs to within its engagement: the engagement's
// general files, or the documents of one testing authorization. A file is
// reachable only through its owner, so the documents of one authorization
// never show up among the general files or under another authorization.
type Owner struct {
	purpose       string
	authorization id.ID
}

// EngagementFiles owns the general files of an engagement.
func EngagementFiles() Owner { return Owner{purpose: PurposeEngagementFile} }

// AuthorizationDocuments owns the documents of a testing authorization.
// The authorization must belong to the engagement.
func AuthorizationDocuments(authorizationID id.ID) Owner {
	return Owner{purpose: PurposeAuthorization, authorization: authorizationID}
}

// Reports owns the PDFs of an engagement's report versions.
func Reports() Owner { return Owner{purpose: PurposeReport} }

// ReportDOCX owns the DOCX files of an engagement's report versions.
func ReportDOCX() Owner { return Owner{purpose: PurposeReportDOCX} }

// Purpose is the stored purpose of the owner's files.
func (o Owner) Purpose() string { return o.purpose }

// AuthorizationID is the owning authorization; zero for general files.
func (o Owner) AuthorizationID() id.ID { return o.authorization }

func (o Owner) valid() bool {
	switch o.purpose {
	case PurposeEngagementFile, PurposeReport, PurposeReportDOCX:
		return o.authorization.IsZero()
	case PurposeAuthorization:
		return !o.authorization.IsZero()
	default:
		return false
	}
}

func (o Owner) limit() int32 {
	if o.purpose == PurposeAuthorization {
		return MaxDocuments
	}
	return MaxFiles
}

func (o Owner) nullAuthorization() id.NullID { return id.Optional(o.authorization) }

// auditDetails adds the owner to the details of a file event. General files
// keep the original details.
func (o Owner) auditDetails(d map[string]string) map[string]string {
	switch o.purpose {
	case PurposeEngagementFile:
	case PurposeAuthorization:
		d["purpose"] = o.purpose
		d["authorization_id"] = o.authorization.String()
	default:
		d["purpose"] = o.purpose
	}
	return d
}

// File is the metadata of a stored file.
type File struct {
	ID           id.ID
	Filename     string
	ContentType  string
	Size         int64
	SHA256       []byte
	UploadedBy   id.ID
	UploaderName string
	CreatedAt    time.Time
}

// Service manages engagement files.
type Service struct {
	q              *store.Queries
	audit          audit.Auditor
	keys           *storage.Keyring
	backend        storage.Backend
	maxBytes       int64
	quota          int64
	reservationTTL time.Duration
	images         *imaging.Renderer
	now            func() time.Time
	log            *slog.Logger
}

// Options are the dependencies of a Service.
type Options struct {
	DB      *sql.DB
	Audit   audit.Auditor
	Keys    *storage.Keyring
	Backend storage.Backend
	// MaxBytes is uploads.max_bytes.
	MaxBytes int64
	// Quota is uploads.engagement_quota_bytes; zero means 2 GiB (or
	// MaxBytes, if larger).
	Quota int64
	// UploadTimeout is uploads.timeout; it sets how long a reservation
	// counts (ReservationTTL). Zero means 15 minutes.
	UploadTimeout time.Duration
	// Images makes evidence previews; nil uses imaging.DefaultLimits.
	Images *imaging.Renderer
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time
	// Log receives failures that are not returned to callers (cleanup).
	Log *slog.Logger
}

// New returns an attachment service.
func New(o Options) *Service {
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	quota := o.Quota
	if quota <= 0 {
		quota = max(2<<30, o.MaxBytes)
	}
	timeout := o.UploadTimeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	images := o.Images
	if images == nil {
		images = imaging.New(imaging.DefaultLimits)
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		q: store.New(o.DB), audit: o.Audit, keys: o.Keys, backend: o.Backend, maxBytes: o.MaxBytes,
		quota: quota, reservationTTL: ReservationTTL(timeout), images: images, now: now, log: log,
	}
}

// MaxBytes is the largest file Upload accepts.
func (s *Service) MaxBytes() int64 { return s.maxBytes }

// CleanFilename validates an uploaded file's name: one line of 1 to
// MaxFilename characters without control or bidirectional formatting
// characters (validate.Line), and no path: separators and the names "."
// and ".." are rejected. The name is metadata only and never becomes part
// of a path.
func CleanFilename(name string) (string, bool) {
	name, ok := validate.Line(name, 1, MaxFilename)
	if !ok || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", false
	}
	return name, true
}

// List returns the files of an owner, newest first.
func (s *Service) List(ctx context.Context, sc policy.InternalScope, eid id.ID, o Owner) ([]File, error) {
	if err := s.checkOwner(ctx, s.q, sc, eid, o); err != nil {
		return nil, err
	}
	rows, err := s.q.ListAttachments(ctx, store.ListAttachmentsParams{
		EngagementID: eid, Purpose: o.purpose, AuthorizationID: o.nullAuthorization(),
		ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: o.limit(),
	})
	if err != nil {
		return nil, fmt.Errorf("listing files: %w", err)
	}
	out := make([]File, 0, len(rows))
	for _, r := range rows {
		out = append(out, File{
			ID: r.ID, Filename: r.Filename, ContentType: r.ContentType, Size: int64(r.SizeBytes), //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
			SHA256: r.Sha256, UploadedBy: r.UploadedBy, UploaderName: r.UploaderName, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

// checkOwner requires the engagement within the scope and, for documents,
// the authorization within the engagement. In a transaction that holds the
// engagement lock, the answer stays true until the commit: deleting an
// authorization locks the engagement too.
func (s *Service) checkOwner(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, o Owner) error {
	if !o.valid() {
		return ErrNotFound
	}
	if o.purpose == PurposeAuthorization {
		_, err := q.CheckTestingAuthorization(ctx, store.CheckTestingAuthorizationParams{
			ID: o.authorization, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("reading authorization: %w", err)
		}
		return nil
	}
	_, err := q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading engagement: %w", err)
	}
	return nil
}

func (s *Service) checkRoom(ctx context.Context, q *store.Queries, eid id.ID, o Owner) error {
	n, err := q.CountAttachments(ctx, store.CountAttachmentsParams{
		EngagementID: eid, Purpose: o.purpose, AuthorizationID: o.nullAuthorization(),
	})
	if err != nil {
		return fmt.Errorf("counting files: %w", err)
	}
	if n >= int64(o.limit()) {
		return ErrTooMany
	}
	return nil
}

// Upload stores a file of exactly size bytes read from body for an owner.
// The engagement (and authorization), the file count and the quota are
// checked and the size is reserved before the body is read; the blob is
// encrypted while it streams into the backend, and only then are its
// metadata and the audit event committed. If anything fails, the blob is
// removed.
func (s *Service) Upload(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o Owner, name string,
	size int64, body io.Reader,
) (File, error) {
	return s.upload(ctx, sc, a, eid, o, name, size, body, nil)
}

// Commit runs in the transaction that commits a stored file's metadata,
// under the engagement's lock. An error rolls both back and removes the
// blob.
type Commit func(q *store.Queries, record func(audit.Event), f File) error

// ReportFile is a document of a report version to store: its PDF
// (Reports) or its DOCX (ReportDOCX).
type ReportFile struct {
	Owner   Owner
	Name    string
	Content []byte
	// ContentType replaces the sniffed type when set: pentmax made and
	// checked the document (a DOCX sniffs as a ZIP archive).
	ContentType string
}

// CommitFiles is Commit for several files, in the order they were given.
type CommitFiles func(q *store.Queries, record func(audit.Event), files []File) error

// StoreReportFiles stores the documents of a report version like Upload: within the quota (one reservation for all of
// them), encrypted, each audited as file.upload with its purpose. commit
// records the files with their version in the same transaction, so the
// version and its documents are stored together or not at all.
func (s *Service) StoreReportFiles(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, docs []ReportFile,
	commit CommitFiles,
) ([]File, error) {
	var total int64
	names := make([]string, len(docs))
	for i, d := range docs {
		if d.Owner.purpose != PurposeReport && d.Owner.purpose != PurposeReportDOCX {
			return nil, fmt.Errorf("attachments: %q is not a report document", d.Owner.purpose)
		}
		filename, ok := CleanFilename(d.Name)
		if !ok {
			return nil, &FieldError{Field: "filename", Reason: ReasonInvalid}
		}
		size := int64(len(d.Content))
		if size > s.maxBytes {
			return nil, ErrTooLarge
		}
		names[i], total = filename, total+size
	}
	rooms := func(q *store.Queries) error {
		for _, d := range docs {
			if err := s.checkOwner(ctx, q, sc, eid, d.Owner); err != nil {
				return err
			}
			if err := s.checkRoom(ctx, q, eid, d.Owner); err != nil {
				return err
			}
		}
		return nil
	}
	if err := rooms(s.q); err != nil {
		return nil, err
	}
	// The version was requested before a closure that may have happened
	// while it rendered: its documents are stored all the same.
	res, err := s.reserve(ctx, sc, eid, total, true, rooms)
	if err != nil {
		return nil, err
	}
	defer s.release(ctx, res)

	blobs := make([]storedBlob, 0, len(docs))
	removeAll := func(why string) {
		for _, b := range blobs {
			s.removeBlob(ctx, blobKey(b.id), why)
		}
	}
	for _, d := range docs {
		blob, err := s.store(ctx, bytes.NewReader(d.Content), int64(len(d.Content)))
		if err != nil {
			removeAll("report document not stored")
			return nil, err
		}
		blobs = append(blobs, blob)
	}

	out := make([]File, len(docs))
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagementIn(ctx, q, sc, eid, true); err != nil {
			return err
		}
		if err := rooms(q); err != nil {
			return err
		}
		if err := s.settle(ctx, q, res, total); err != nil {
			return err
		}
		for i, d := range docs {
			blob := blobs[i]
			if d.ContentType != "" {
				blob.contentType = d.ContentType
			}
			if err := q.CreateAttachment(ctx, blob.params(eid, d.Owner.purpose, names[i], a.UserID, nil)); err != nil {
				return fmt.Errorf("storing file metadata: %w", err)
			}
			record(a.Event(audit.ActionFileUpload, audit.OutcomeSuccess, eid, d.Owner.auditDetails(map[string]string{
				"file_id": blob.id.String(), "size": strconv.FormatInt(blob.size, 10), "content_type": blob.contentType,
			})))
			f, err := get(ctx, q, sc, eid, d.Owner, blob.id)
			if err != nil {
				return err
			}
			out[i] = f
		}
		return commit(q, record, out)
	})
	if err != nil {
		removeAll("report documents not committed")
		return nil, err
	}
	return out, nil
}

func (s *Service) upload(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o Owner, name string,
	size int64, body io.Reader, commit Commit,
) (File, error) {
	filename, ok := CleanFilename(name)
	if !ok {
		return File{}, &FieldError{Field: "filename", Reason: ReasonInvalid}
	}
	if size < 0 || size > s.maxBytes {
		return File{}, ErrTooLarge
	}
	if err := s.checkOwner(ctx, s.q, sc, eid, o); err != nil {
		return File{}, err
	}
	res, err := s.reserve(ctx, sc, eid, size, false, func(q *store.Queries) error {
		if err := s.checkOwner(ctx, q, sc, eid, o); err != nil {
			return err
		}
		return s.checkRoom(ctx, q, eid, o)
	})
	if err != nil {
		return File{}, err
	}
	defer s.release(ctx, res)

	blob, err := s.store(ctx, body, size)
	if err != nil {
		return File{}, err
	}

	var out File
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		// The authorization may have been deleted while the body streamed.
		if err := s.checkOwner(ctx, q, sc, eid, o); err != nil {
			return err
		}
		if err := s.checkRoom(ctx, q, eid, o); err != nil {
			return err
		}
		if err := s.settle(ctx, q, res, size); err != nil {
			return err
		}
		if err := q.CreateAttachment(ctx, blob.params(eid, o.purpose, filename, a.UserID, func(p *store.CreateAttachmentParams) {
			p.AuthorizationID = o.nullAuthorization()
		})); err != nil {
			return fmt.Errorf("storing file metadata: %w", err)
		}
		record(a.Event(audit.ActionFileUpload, audit.OutcomeSuccess, eid, o.auditDetails(map[string]string{
			"file_id": blob.id.String(), "size": strconv.FormatInt(size, 10), "content_type": blob.contentType,
		})))
		if out, err = get(ctx, q, sc, eid, o, blob.id); err != nil {
			return err
		}
		if commit != nil {
			return commit(q, record, out)
		}
		return nil
	})
	if err != nil {
		s.removeBlob(ctx, blobKey(blob.id), "upload not committed")
		return File{}, err
	}
	return out, nil
}

// storedBlob is an encrypted blob in the backend whose metadata is not
// committed yet.
type storedBlob struct {
	id          id.ID
	size        int64
	sum         []byte
	contentType string
	keyID       string
	wrapped     []byte
}

// params returns the metadata row of the blob; set adds owner columns.
func (b storedBlob) params(eid id.ID, purpose, filename string, uploader id.ID, set func(*store.CreateAttachmentParams)) store.CreateAttachmentParams {
	p := store.CreateAttachmentParams{
		ID: b.id, EngagementID: eid, Purpose: purpose, Filename: filename, ContentType: b.contentType,
		SizeBytes: uint64(b.size), //nolint:gosec // G115: 0 <= size <= maxBytes or a rendition limit.
		Sha256:    b.sum, KeyID: b.keyID, WrappedDek: b.wrapped, UploadedBy: uploader,
	}
	if set != nil {
		set(&p)
	}
	return p
}

// store encrypts exactly size bytes of body into a new blob under a fresh
// data key.
func (s *Service) store(ctx context.Context, body io.Reader, size int64) (storedBlob, error) {
	fid, err := id.New()
	if err != nil {
		return storedBlob{}, err
	}
	dek, wrapped, kid, err := s.keys.NewDEK(fid[:])
	if err != nil {
		return storedBlob{}, err
	}
	defer clear(dek)
	sum, contentType, err := s.put(ctx, blobKey(fid), fid, dek, body, size)
	if err != nil {
		return storedBlob{}, err
	}
	return storedBlob{id: fid, size: size, sum: sum, contentType: contentType, keyID: kid, wrapped: wrapped}, nil
}

// openBlob returns a reader of a stored blob's plaintext, authenticated
// segment by segment, failing on a size mismatch.
func (s *Service) openBlob(ctx context.Context, b storedBlob) (io.ReadCloser, error) {
	dek, err := s.keys.Unwrap(b.keyID, b.wrapped, b.id[:])
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	blob, err := s.backend.Get(ctx, blobKey(b.id))
	if err != nil {
		return nil, err
	}
	dec, err := storage.NewDecryptReader(blob, dek, b.id[:])
	if err != nil {
		_ = blob.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{&exactSize{r: dec, left: b.size}, blob}, nil
}

// put encrypts body into the backend and returns the plaintext's SHA-256
// and detected media type.
func (s *Service) put(ctx context.Context, key string, fid id.ID, dek []byte, body io.Reader, size int64) ([]byte, string, error) {
	pr, pw := io.Pipe()
	type result struct {
		sum   []byte
		ctype string
		err   error
	}
	done := make(chan result, 1)
	go func() {
		h := sha256.New()
		sn := &sniffer{}
		src := &bodyReader{r: io.LimitReader(body, size+1)}
		res := result{}
		enc, err := storage.NewEncryptWriter(pw, dek, fid[:])
		if err == nil {
			var n int64
			n, err = io.Copy(io.MultiWriter(enc, h, sn), src)
			switch {
			case src.err != nil:
				err = fmt.Errorf("%w: %w", ErrIncomplete, src.err)
			case err != nil:
				// Writing failed: the backend stopped reading; its error
				// is the one that matters.
			case n != size:
				err = ErrIncomplete
			default:
				err = enc.Close()
			}
		}
		if err == nil {
			res.sum, res.ctype = h.Sum(nil), sn.contentType()
		}
		res.err = err
		_ = pw.CloseWithError(err)
		done <- res
	}()
	perr := s.backend.Put(ctx, key, pr, storage.CiphertextSize(size))
	// Unblock the encrypting goroutine if the backend stopped reading early.
	_ = pr.CloseWithError(errors.New("backend stopped reading"))
	res := <-done
	switch {
	case errors.Is(res.err, ErrIncomplete):
		// The client's body explains the backend's failure; the backend
		// left no blob.
		return nil, "", res.err
	case perr != nil:
		return nil, "", fmt.Errorf("storing file: %w", perr)
	case res.err != nil:
		return nil, "", fmt.Errorf("encrypting file: %w", res.err)
	}
	return res.sum, res.ctype, nil
}

// bodyReader remembers a read error of the request body, so that it can be
// told apart from a failing backend.
type bodyReader struct {
	r   io.Reader
	err error
}

func (b *bodyReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		b.err = err
	}
	return n, err
}

// sniffer keeps the first bytes for content-type detection.
type sniffer struct{ head []byte }

func (s *sniffer) Write(p []byte) (int, error) {
	if room := sniffLen - len(s.head); room > 0 {
		s.head = append(s.head, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// contentType is the media type detected from the content (WHATWG MIME
// sniffing); the client's claims are ignored.
func (s *sniffer) contentType() string {
	return http.DetectContentType(s.head)
}

// Download is an opened file: its metadata and its decrypted content. The
// content is authenticated segment by segment while it is read; a read
// error means the stored file is damaged or was tampered with.
type Download struct {
	File
	io.Reader
	closer io.Closer
}

// NewDownload wraps already verified content, e.g. for test doubles of the
// service.
func NewDownload(f File, content io.Reader, closer io.Closer) *Download {
	return &Download{File: f, Reader: content, closer: closer}
}

// Close releases the blob.
func (d *Download) Close() error { return d.closer.Close() }

// Open opens a file for reading and records the download (best-effort). A missing blob or key fails closed with ErrUnavailable.
func (s *Service) Open(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o Owner, fid id.ID) (*Download, error) {
	if !o.valid() {
		return nil, ErrNotFound
	}
	r, err := s.q.GetAttachment(ctx, store.GetAttachmentParams{
		ID: fid, EngagementID: eid, Purpose: o.purpose, AuthorizationID: o.nullAuthorization(),
		ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading file: %w", err)
	}
	f := File{
		ID: r.ID, Filename: r.Filename, ContentType: r.ContentType, Size: int64(r.SizeBytes), //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
		SHA256: r.Sha256, UploadedBy: r.UploadedBy, UploaderName: r.UploaderName, CreatedAt: r.CreatedAt,
	}
	d, err := s.open(ctx, f, r.KeyID, r.WrappedDek)
	if err != nil {
		return nil, err
	}
	s.audit.Record(ctx, a.Event(audit.ActionFileDownload, audit.OutcomeSuccess, eid, o.auditDetails(map[string]string{"file_id": fid.String()})))
	return d, nil
}

// Stored is a file row its caller read through its own query scope (the
// report delivery), with the file's wrapped key.
type Stored struct {
	File
	KeyID   string
	Wrapped []byte
}

// OpenStored opens a file the caller already found within its scope, like
// Open, but records nothing: the caller records the download itself, in
// one transaction with what it means (reports.Service). A missing
// blob or key fails closed with ErrUnavailable.
func (s *Service) OpenStored(ctx context.Context, f Stored) (*Download, error) {
	return s.open(ctx, f.File, f.KeyID, f.Wrapped)
}

// open unwraps a file's key, opens its blob and authenticates the first
// segment: a swapped, foreign or damaged blob fails here, before the caller
// has sent anything (and before a download is recorded). A missing blob or
// key fails closed with ErrUnavailable; details are logged.
func (s *Service) open(ctx context.Context, f File, keyID string, wrapped []byte) (*Download, error) {
	fid := f.ID
	dek, err := s.keys.Unwrap(keyID, wrapped, fid[:])
	if err != nil {
		s.log.ErrorContext(ctx, "file key unusable", slog.String("file_id", fid.String()),
			slog.String("key_id", keyID), slog.String("error", err.Error()))
		return nil, ErrUnavailable
	}
	defer clear(dek)
	blob, err := s.backend.Get(ctx, blobKey(fid))
	if err != nil {
		s.log.ErrorContext(ctx, "file blob unavailable", slog.String("file_id", fid.String()), slog.String("error", err.Error()))
		return nil, ErrUnavailable
	}
	dec, err := storage.NewDecryptReader(blob, dek, fid[:])
	if err != nil {
		_ = blob.Close()
		s.log.ErrorContext(ctx, "file blob damaged", slog.String("file_id", fid.String()), slog.String("error", err.Error()))
		return nil, ErrUnavailable
	}
	content := bufio.NewReaderSize(&exactSize{r: dec, left: f.Size}, storage.SegmentSize)
	if _, err := content.Peek(1); err != nil && !errors.Is(err, io.EOF) {
		_ = blob.Close()
		s.log.ErrorContext(ctx, "file blob damaged", slog.String("file_id", fid.String()), slog.String("error", err.Error()))
		return nil, ErrUnavailable
	}
	return &Download{File: f, Reader: content, closer: blob}, nil
}

// exactSize fails if the decrypted content is longer or shorter than the
// recorded size (a valid blob of another length cannot exist for this
// file, but the check is cheap).
type exactSize struct {
	r    io.Reader
	left int64
}

var errSizeMismatch = errors.New("attachments: content length does not match the stored size")

func (e *exactSize) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	e.left -= int64(n)
	if e.left < 0 || (errors.Is(err, io.EOF) && e.left != 0) {
		return n, errSizeMismatch
	}
	return n, err
}

// Delete deletes a file. The metadata and the audit event are committed
// first; then the blob is removed. If that fails, the orphan sweeper
// removes it later (SweepOrphans).
func (s *Service) Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o Owner, fid id.ID) error {
	if !o.valid() {
		return ErrNotFound
	}
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		row, err := q.LockAttachment(ctx, store.LockAttachmentParams{
			ID: fid, EngagementID: eid, Purpose: o.purpose, AuthorizationID: o.nullAuthorization(),
		})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking file: %w", err)
		}
		if err := q.DeleteAttachment(ctx, store.DeleteAttachmentParams{ID: fid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting file: %w", err)
		}
		record(a.Event(audit.ActionFileDelete, audit.OutcomeSuccess, eid, o.auditDetails(map[string]string{
			"file_id": fid.String(), "size": strconv.FormatUint(row.SizeBytes, 10), "content_type": row.ContentType,
		})))
		return nil
	})
	if err != nil {
		return err
	}
	s.removeBlob(ctx, blobKey(fid), "file deleted")
	return nil
}

// RemoveBlobs removes the stored blobs of files whose metadata a committed
// change deleted (e.g. the documents of a deleted authorization). Failures
// are logged; the orphan sweeper retries them.
func (s *Service) RemoveBlobs(ctx context.Context, fids []id.ID, why string) {
	s.DeleteBlobs(ctx, fids, why)
}

// DeleteBlobs is RemoveBlobs that reports how many blobs were removed and
// how many removals failed, for the purge report. A blob that
// was already gone counts as removed: the backend no longer holds it.
func (s *Service) DeleteBlobs(ctx context.Context, fids []id.ID, why string) (removed, failed int) {
	for _, fid := range fids {
		if s.removeBlob(ctx, blobKey(fid), why) {
			removed++
		} else {
			failed++
		}
	}
	return removed, failed
}

// removeBlob deletes a blob whose metadata is gone or was never committed.
// It outlives the request; failures are left to the sweeper. It reports
// whether the backend confirmed the removal.
func (s *Service) removeBlob(ctx context.Context, key, why string) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := s.backend.Delete(ctx, key); err != nil {
		s.log.WarnContext(ctx, "removing blob failed; the sweeper retries", slog.String("blob", key),
			slog.String("reason", why), slog.String("error", err.Error()))
		return false
	}
	return true
}

func blobKey(fid id.ID) string {
	return strings.ReplaceAll(fid.String(), "-", "")
}

// lockEngagement locks an engagement for a change of its files and
// refuses a closed or cancelled one (lifecycle.ErrFrozen).
func lockEngagement(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) error {
	return lockEngagementIn(ctx, q, sc, eid, false)
}

// lockEngagementIn locks an engagement; frozenOK accepts a closed or
// cancelled one (the documents of a report version requested before the
// closure).
func lockEngagementIn(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, frozenOK bool) error {
	e, err := q.LockEngagement(ctx, store.LockEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking engagement: %w", err)
	}
	if !frozenOK && lifecycle.Frozen(lifecycle.State(e.State)) {
		return lifecycle.ErrFrozen
	}
	return nil
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, o Owner, fid id.ID) (File, error) {
	r, err := q.GetAttachment(ctx, store.GetAttachmentParams{
		ID: fid, EngagementID: eid, Purpose: o.purpose, AuthorizationID: o.nullAuthorization(),
		ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	if err != nil {
		return File{}, fmt.Errorf("reading file: %w", err)
	}
	return File{
		ID: r.ID, Filename: r.Filename, ContentType: r.ContentType, Size: int64(r.SizeBytes), //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
		SHA256: r.Sha256, UploadedBy: r.UploadedBy, UploaderName: r.UploaderName, CreatedAt: r.CreatedAt,
	}, nil
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		// Statements prepared once per transaction (db.StmtCache):
		// imports and copies run the same statements many times.
		cache := db.NewStmtCache(tx)
		defer func() { _ = cache.Close() }()
		return fn(store.New(cache), record)
	})
}
