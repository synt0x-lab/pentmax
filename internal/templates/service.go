package templates

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/docx"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

// Errors of the service.
var (
	ErrNotFound = errors.New("templates: not found")
	// ErrNameTaken: a new template's name is used by another template.
	ErrNameTaken = errors.New("templates: name taken")
	// ErrNameMismatch: a version's manifest names another template.
	ErrNameMismatch = errors.New("templates: manifest names another template")
	// ErrBuiltin: built-in templates are managed by pentmax.
	ErrBuiltin = errors.New("templates: built-in template")
	// ErrInUse: a report version was rendered with the template version.
	ErrInUse = errors.New("templates: version in use")
	// ErrCorrupt: the stored file is missing or differs from its SHA-256.
	ErrCorrupt = errors.New("templates: stored template is missing or changed")
	// ErrNoRenderer: previews need a renderer (renderer.url).
	ErrNoRenderer = errors.New("templates: no renderer configured")
	// ErrUnknownLocale: a preview locale that is not configured.
	ErrUnknownLocale = errors.New("templates: locale not configured")
)

// DuplicateError reports that the same content is already a version of the
// template.
type DuplicateError struct{ Number int }

func (e *DuplicateError) Error() string {
	return "templates: identical to version " + strconv.Itoa(e.Number)
}

// Renderer renders bundles (render.Client).
type Renderer interface {
	Render(ctx context.Context, b render.Bundle, o render.Params, dst io.Writer) (render.Result, error)
}

// Version is a template version.
type Version struct {
	ID, TemplateID     id.ID
	Name               string
	Number             int
	Title, Description string
	SHA256             []byte
	Size               int64
	Files              int
	Locales            []string
	DataSchema         int
	// Kind is the kind of report data the version reads (report.Kinds).
	Kind         string
	Warnings     []Problem
	Builtin      bool
	UploadedBy   id.NullID
	UploaderName string
	CreatedAt    time.Time
	// InUse: a report version was rendered with it; it cannot be deleted.
	InUse bool
}

// Template is a template with its versions, newest first.
type Template struct {
	ID       id.ID
	Name     string
	Builtin  bool
	Versions []Version
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Store keeps the version files (reports.templates_path).
	Store storage.Backend
	// MaxBytes is reports.template_max_bytes.
	MaxBytes int64
	// Locales are the configured report locales.
	Locales []string
	// Renderer renders previews; nil: previews are unavailable.
	Renderer Renderer
	// MaxBundleBytes is renderer.max_bundle_bytes.
	MaxBundleBytes int64
	// Slot is the application's one render slot, shared with report renders:
	// a preview holds a bundle and a document like a
	// render does. nil gives the service its own (tests).
	Slot render.Slot
	// InUse reports whether a report version uses a template version
	// (reports.TemplateInUse); nil means none does (tests).
	InUse func(ctx context.Context, versionID id.ID) (bool, error)
	Log   *slog.Logger
	Now   func() time.Time
}

// Service manages report templates.
type Service struct {
	o       Options
	q       *store.Queries
	preview render.Slot
}

// New returns a template service.
func New(o Options) *Service {
	if o.InUse == nil {
		o.InUse = func(context.Context, id.ID) (bool, error) { return false, nil }
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Slot == nil {
		o.Slot = render.NewSlot()
	}
	return &Service{o: o, q: store.New(o.DB), preview: o.Slot}
}

// MaxBytes is the upload limit.
func (s *Service) MaxBytes() int64 { return s.o.MaxBytes }

// PreviewAvailable reports whether a renderer is configured.
func (s *Service) PreviewAvailable() bool { return s.o.Renderer != nil }

// List returns the templates by name with their versions, newest first.
func (s *Service) List(ctx context.Context) ([]Template, error) {
	rows, err := s.q.ListReportTemplateVersions(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing report templates: %w", err)
	}
	var out []Template
	for _, r := range rows {
		v, err := s.version(ctx, store.GetReportTemplateVersionRow(r))
		if err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != v.TemplateID {
			out = append(out, Template{ID: v.TemplateID, Name: v.Name})
		}
		t := &out[len(out)-1]
		t.Versions = append(t.Versions, v)
		t.Builtin = t.Builtin || v.Builtin
	}
	return out, nil
}

func (s *Service) version(ctx context.Context, r store.GetReportTemplateVersionRow) (Version, error) {
	var warnings []Problem
	if err := json.Unmarshal(r.Warnings, &warnings); err != nil {
		return Version{}, fmt.Errorf("reading the warnings of template version %s: %w", r.ID, err)
	}
	inUse, err := s.o.InUse(ctx, r.ID)
	if err != nil {
		return Version{}, fmt.Errorf("checking the use of template version %s: %w", r.ID, err)
	}
	locales := []string{}
	if r.Locales != "" {
		locales = strings.Split(r.Locales, ",")
	}
	if warnings == nil {
		warnings = []Problem{}
	}
	return Version{
		ID: r.ID, TemplateID: r.TemplateID, Name: r.Name, Number: int(r.Number), Title: r.Title, Description: r.Description,
		SHA256: r.Sha256, Size: int64(r.Size), Files: int(r.Files), Locales: locales, DataSchema: int(r.DataSchema), //nolint:gosec // G115: bounded by the upload limits.
		Kind: r.Kind, Warnings: warnings, Builtin: r.Builtin, UploadedBy: r.UploadedBy, UploaderName: r.UploaderName,
		CreatedAt: r.CreatedAt, InUse: inUse,
	}, nil
}

// Get returns a version of a template.
func (s *Service) Get(ctx context.Context, tid, vid id.ID) (Version, error) {
	r, err := s.q.GetReportTemplateVersion(ctx, store.GetReportTemplateVersionParams{ID: vid, TemplateID: tid})
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, ErrNotFound
	}
	if err != nil {
		return Version{}, fmt.Errorf("reading template version: %w", err)
	}
	return s.version(ctx, r)
}

// prepared is an upload after its checks.
type prepared struct {
	pkg      *Package
	warnings []Problem
	tar      []byte
	sum      [32]byte
}

func (s *Service) prepare(zipFile []byte) (*prepared, error) {
	files, err := ReadZip(zipFile, s.o.MaxBytes)
	if err != nil {
		return nil, err
	}
	pkg, warnings, err := Check(files, s.o.Locales)
	if err != nil {
		return nil, err
	}
	t, err := CanonicalTar(pkg.Files)
	if err != nil {
		return nil, fmt.Errorf("packing the template: %w", err)
	}
	if warnings == nil {
		warnings = []Problem{}
	}
	return &prepared{pkg: pkg, warnings: warnings, tar: t, sum: sha256.Sum256(t)}, nil
}

// Create uploads a new template: the ZIP's manifest names it, and it must
// not exist. The upload becomes version 1.
func (s *Service) Create(ctx context.Context, a audit.Actor, zipFile []byte) (Version, error) {
	p, err := s.prepare(zipFile)
	if err != nil {
		return Version{}, err
	}
	tid, err := id.New()
	if err != nil {
		return Version{}, err
	}
	var vid id.ID
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := q.CreateReportTemplate(ctx, store.CreateReportTemplateParams{ID: tid, Name: p.pkg.Manifest.Name}); err != nil {
			if isDuplicate(err) {
				return ErrNameTaken
			}
			return fmt.Errorf("creating template: %w", err)
		}
		vid, err = s.insertVersion(ctx, q, tid, 1, p, false, id.Optional(a.UserID))
		if err != nil {
			return err
		}
		record(uploadEvent(a, tid, vid, 1, p))
		return nil
	})
	if err != nil {
		return Version{}, err
	}
	return s.Get(ctx, tid, vid)
}

// AddVersion uploads a new version of a template. The manifest must name
// the template; content identical to an existing version is refused.
func (s *Service) AddVersion(ctx context.Context, a audit.Actor, tid id.ID, zipFile []byte) (Version, error) {
	p, err := s.prepare(zipFile)
	if err != nil {
		return Version{}, err
	}
	var vid id.ID
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		t, err := q.LockReportTemplate(ctx, tid)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking template: %w", err)
		}
		switch {
		case t.Builtin:
			return ErrBuiltin
		case t.Name != p.pkg.Manifest.Name:
			return ErrNameMismatch
		}
		n, err := s.nextNumber(ctx, q, tid, p.sum)
		if err != nil {
			return err
		}
		vid, err = s.insertVersion(ctx, q, tid, n, p, false, id.Optional(a.UserID))
		if err != nil {
			return err
		}
		record(uploadEvent(a, tid, vid, n, p))
		return nil
	})
	if err != nil {
		return Version{}, err
	}
	return s.Get(ctx, tid, vid)
}

// nextNumber returns the number of a new version, or a DuplicateError.
func (s *Service) nextNumber(ctx context.Context, q *store.Queries, tid id.ID, sum [32]byte) (int, error) {
	dup, err := q.FindReportTemplateVersionBySHA256(ctx, store.FindReportTemplateVersionBySHA256Params{TemplateID: tid, Sha256: sum[:]})
	switch {
	case err == nil:
		return 0, &DuplicateError{Number: int(dup.Number)}
	case !errors.Is(err, sql.ErrNoRows):
		return 0, fmt.Errorf("checking for duplicates: %w", err)
	}
	n, err := q.NextReportTemplateVersionNumber(ctx, tid)
	if err != nil {
		return 0, fmt.Errorf("numbering the version: %w", err)
	}
	return int(n), nil
}

// insertVersion writes the file, then the row; the caller's transaction
// commits both or neither (a file whose row never commits is an orphan the
// startup sweep removes).
func (s *Service) insertVersion(ctx context.Context, q *store.Queries, tid id.ID, number int, p *prepared, builtin bool, by id.NullID) (id.ID, error) {
	vid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	warnings, err := json.Marshal(p.warnings)
	if err != nil {
		return id.ID{}, err
	}
	if err := s.o.Store.Put(ctx, key(vid), bytes.NewReader(p.tar), int64(len(p.tar))); err != nil {
		return id.ID{}, fmt.Errorf("storing the template: %w", err)
	}
	m := p.pkg.Manifest
	err = q.CreateReportTemplateVersion(ctx, store.CreateReportTemplateVersionParams{
		ID: vid, TemplateID: tid, Number: uint32(number), Title: m.Title, Description: m.Description, //nolint:gosec // G115: small.
		Sha256: p.sum[:], Size: uint64(len(p.tar)), Files: uint32(len(p.pkg.Files)), Locales: strings.Join(p.pkg.Locales, ","), //nolint:gosec // G115: bounded.
		DataSchema: uint16(m.DataSchema), Kind: m.Kind, Warnings: warnings, Builtin: builtin, UploadedBy: by, //nolint:gosec // G115: checked against report.SchemaVersion.
	})
	if err != nil {
		_ = s.o.Store.Delete(context.WithoutCancel(ctx), key(vid))
		if isDuplicate(err) {
			return id.ID{}, &DuplicateError{}
		}
		return id.ID{}, fmt.Errorf("recording the version: %w", err)
	}
	return vid, nil
}

func uploadEvent(a audit.Actor, tid, vid id.ID, number int, p *prepared) audit.Event {
	return a.Event(audit.ActionReportTemplateUpload, audit.OutcomeSuccess, tid, map[string]string{
		"version_id": vid.String(), "number": strconv.Itoa(number), "name": p.pkg.Manifest.Name,
		"sha256": hex.EncodeToString(p.sum[:]), "size": strconv.Itoa(len(p.tar)), "warnings": strconv.Itoa(len(p.warnings)),
	})
}

// Open returns a version and its files, checked against the stored SHA-256.
func (s *Service) Open(ctx context.Context, tid, vid id.ID) (Version, map[string][]byte, error) {
	v, err := s.Get(ctx, tid, vid)
	if err != nil {
		return Version{}, nil, err
	}
	files, err := s.read(ctx, v)
	if err != nil {
		return Version{}, nil, err
	}
	return v, files, nil
}

func (s *Service) read(ctx context.Context, v Version) (map[string][]byte, error) {
	rc, err := s.o.Store.Get(ctx, key(v.ID))
	if errors.Is(err, storage.ErrNotFound) {
		s.o.Log.ErrorContext(ctx, "report template file missing", slog.String("version_id", v.ID.String()))
		return nil, ErrCorrupt
	}
	if err != nil {
		return nil, fmt.Errorf("opening the template: %w", err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, v.Size+1))
	if err != nil {
		return nil, fmt.Errorf("reading the template: %w", err)
	}
	sum := sha256.Sum256(b)
	if int64(len(b)) != v.Size || subtle.ConstantTimeCompare(sum[:], v.SHA256) != 1 {
		s.o.Log.ErrorContext(ctx, "report template file changed", slog.String("version_id", v.ID.String()))
		return nil, ErrCorrupt
	}
	return untar(b)
}

// untar reads a canonical tar archive written by CanonicalTar.
func untar(b []byte) (map[string][]byte, error) {
	tr := tar.NewReader(bytes.NewReader(b))
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil || h.Typeflag != tar.TypeReg || !render.ValidPath(h.Name) {
			return nil, ErrCorrupt
		}
		c, err := io.ReadAll(tr)
		if err != nil {
			return nil, ErrCorrupt
		}
		out[h.Name] = c
	}
}

// RecordDownload records that a version was downloaded (best-effort).
func (s *Service) RecordDownload(ctx context.Context, a audit.Actor, v Version) {
	s.o.Audit.Record(ctx, a.Event(audit.ActionReportTemplateDownload, audit.OutcomeSuccess, v.TemplateID, map[string]string{
		"version_id": v.ID.String(), "number": strconv.Itoa(v.Number),
	}))
}

// Delete deletes a version that no report uses and that is not built in;
// the template goes with its last version.
func (s *Service) Delete(ctx context.Context, a audit.Actor, tid, vid id.ID) error {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		t, err := q.LockReportTemplate(ctx, tid)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking template: %w", err)
		}
		r, err := q.GetReportTemplateVersion(ctx, store.GetReportTemplateVersionParams{ID: vid, TemplateID: tid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("reading template version: %w", err)
		}
		if t.Builtin || r.Builtin {
			return ErrBuiltin
		}
		used, err := s.o.InUse(ctx, vid)
		if err != nil {
			return fmt.Errorf("checking the use of the version: %w", err)
		}
		if used {
			return ErrInUse
		}
		if _, err := q.DeleteReportTemplateVersion(ctx, store.DeleteReportTemplateVersionParams{ID: vid, TemplateID: tid}); err != nil {
			if isReferenced(err) {
				// A report version was requested since InUse looked: the
				// foreign key keeps the template version.
				return ErrInUse
			}
			return fmt.Errorf("deleting template version: %w", err)
		}
		left, err := q.CountReportTemplateVersions(ctx, tid)
		if err != nil {
			return fmt.Errorf("counting template versions: %w", err)
		}
		if left == 0 {
			if err := q.DeleteReportTemplate(ctx, tid); err != nil {
				return fmt.Errorf("deleting template: %w", err)
			}
		}
		record(a.Event(audit.ActionReportTemplateDelete, audit.OutcomeSuccess, tid, map[string]string{
			"version_id": vid.String(), "number": strconv.FormatUint(uint64(r.Number), 10), "name": t.Name,
			"sha256": hex.EncodeToString(r.Sha256), "template_deleted": strconv.FormatBool(left == 0),
		}))
		return nil
	})
	if err != nil {
		return err
	}
	// After the commit: a file without a row is harmless, a row without its
	// file is not. A failed removal is left to the startup sweep.
	if err := s.o.Store.Delete(ctx, key(vid)); err != nil {
		s.o.Log.WarnContext(ctx, "removing a deleted template's file failed", slog.String("version_id", vid.String()), slog.String("error", err.Error()))
	}
	return nil
}

// CodeDOCXInvalid is the render error code of a DOCX preview that fails the
// package check (never expected: the document has no raw content and the
// reference document was checked on upload).
const CodeDOCXInvalid = "docx_invalid"

// Preview renders a version with the sample data in locale and writes the
// document of format to dst: the PDF, or the DOCX of the version's kind
// with its texts and reference document, checked and dated like
// a report's (internal/reports). A preview waits for the render slot it
// shares with report renders.
func (s *Service) Preview(ctx context.Context, tid, vid id.ID, locale string, format render.Format, dst io.Writer) (Version, error) {
	if s.o.Renderer == nil {
		return Version{}, ErrNoRenderer
	}
	if !slices.Contains(s.o.Locales, locale) {
		return Version{}, ErrUnknownLocale
	}
	v, files, err := s.Open(ctx, tid, vid)
	if err != nil {
		return Version{}, err
	}
	release, err := s.preview.Acquire(ctx)
	if err != nil {
		return Version{}, err
	}
	defer release()
	now := s.o.Now()
	bu, sample := report.NewBundler(nil, s.o.MaxBundleBytes), report.SampleFor(v.Kind, locale, now)
	if format == render.FormatDOCX {
		return v, s.previewDOCX(ctx, bu, sample, files, BuiltinFor(v.Kind), now, dst)
	}
	b, err := bu.Bundle(ctx, policy.InternalScope{}, audit.Actor{}, sample, files)
	if err != nil {
		return Version{}, err
	}
	if _, err := s.o.Renderer.Render(ctx, b, render.Params{CreatedAt: now}, dst); err != nil {
		return Version{}, err
	}
	return v, nil
}

func (s *Service) previewDOCX(ctx context.Context, bu *report.Bundler, sample *report.Snapshot, files, fallback map[string][]byte,
	now time.Time, dst io.Writer,
) error {
	b, _, err := bu.DOCXBundle(ctx, policy.InternalScope{}, audit.Actor{}, sample, files, fallback)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	if _, err := s.o.Renderer.Render(ctx, b, render.Params{CreatedAt: now}, &out); err != nil {
		return err
	}
	if err := docx.Check(out.Bytes(), docx.Output); err != nil {
		return &render.Error{Code: CodeDOCXInvalid, Detail: "the DOCX fails the package check", Diagnostics: strings.Join(docx.Problems(err), "\n")}
	}
	dated, err := docx.Finish(out.Bytes(), now)
	if err != nil {
		return err
	}
	_, err = dst.Write(dated)
	return err
}

// SweepOrphans removes stored files without a version that are older than
// olderThan: leftovers of uploads whose transaction failed and of deletions
// whose file removal failed. Files the store does not list as blobs (any
// other name, e.g. copied by hand) are never used and left alone.
func (s *Service) SweepOrphans(ctx context.Context, olderThan time.Time) (int, error) {
	removed := 0
	err := s.o.Store.List(ctx, olderThan, func(o storage.Object) error {
		vid, ok := versionOfKey(o.Key)
		if !ok || !o.ModTime.Before(olderThan) {
			return nil
		}
		n, err := s.q.ReportTemplateVersionExists(ctx, vid)
		if err != nil {
			return fmt.Errorf("checking template file %s: %w", o.Key, err)
		}
		if n > 0 {
			return nil
		}
		if err := s.o.Store.Delete(ctx, o.Key); err != nil {
			return err
		}
		removed++
		return nil
	})
	return removed, err
}

// versionOfKey is the version ID a stored file is named by.
func versionOfKey(key string) (id.ID, bool) {
	b, err := hex.DecodeString(key)
	if err != nil {
		return id.ID{}, false
	}
	vid, err := id.FromBytes(b)
	return vid, err == nil
}

// key is the stored file name of a version.
func key(vid id.ID) string { return hex.EncodeToString(vid[:]) }

func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.o.Audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}

// mysqlDuplicateEntry is ER_DUP_ENTRY.
const mysqlDuplicateEntry = 1062

func isDuplicate(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == mysqlDuplicateEntry
}

// mysqlRowIsReferenced is ER_ROW_IS_REFERENCED_2: a foreign key restricts
// the deletion.
const mysqlRowIsReferenced = 1451

func isReferenced(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == mysqlRowIsReferenced
}
