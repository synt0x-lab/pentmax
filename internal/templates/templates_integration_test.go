//go:build integration

package templates_test

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/docx"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/report/pdftext"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/templates"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	svc   *templates.Service
	dir   string
	store *storage.Volume
	db    *sql.DB
	ada   audit.Actor
	inUse map[id.ID]bool
}

func newEnv(t *testing.T, renderer templates.Renderer) (*env, *templates.Service) {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	dir := t.TempDir()
	vol, err := storage.OpenVolume(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vol.Close() })
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.New(pool).CreateUser(t.Context(), store.CreateUserParams{
		ID: uid, Email: "ada@example.test", DisplayName: "Ada", Role: string(identity.RoleAdmin),
	}); err != nil {
		t.Fatal(err)
	}
	e := &env{dir: dir, store: vol, db: pool, ada: audit.Actor{UserID: uid, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}, inUse: map[id.ID]bool{}}
	svc := templates.New(templates.Options{
		DB: pool, Audit: rec, Store: vol, MaxBytes: 8 << 20, Locales: []string{"en", "de"}, Renderer: renderer,
		MaxBundleBytes: 64 << 20,
		InUse:          func(_ context.Context, vid id.ID) (bool, error) { return e.inUse[vid], nil },
	})
	e.svc = svc
	return e, svc
}

func templateZip(t *testing.T, name, greeting string) []byte {
	t.Helper()
	en := report.LibraryMessages()
	en["hello"] = greeting
	b, err := json.Marshal(en)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := templates.WriteZip(&buf, map[string][]byte{
		"template.json": []byte(`{"format": 1, "name": "` + name + `", "title": "T", "description": "d", "data_schema": 1}`),
		"main.typ":      []byte("#import \"pentmax/i18n.typ\": t\n#let data = json(\"data.json\")\n#t(\"hello\", name: data.engagement.name)\n"),
		"i18n/en.json":  b,
		"i18n/de.json":  []byte(`{"hello": "Hallo {name}"}`),
	}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func uniqueName(t *testing.T) string {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return "t-" + strings.ToLower(v.String()[24:])
}

func TestUploadsAndVersions(t *testing.T) {
	t.Parallel()
	e, svc := newEnv(t, nil)
	ctx := t.Context()
	name := uniqueName(t)

	v1, err := svc.Create(ctx, e.ada, templateZip(t, name, "Hello {name}"))
	if err != nil {
		t.Fatal(err)
	}
	if v1.Number != 1 || v1.Name != name || strings.Join(v1.Locales, ",") != "en,de" || v1.UploaderName != "Ada" || v1.Builtin {
		t.Errorf("version 1 = %+v", v1)
	}
	// de lacks every pentmax.* message: a stored warning, not an error.
	if len(v1.Warnings) == 0 || !strings.Contains(v1.Warnings[0].Message, "fall back to en") {
		t.Errorf("warnings = %v", v1.Warnings)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportTemplateUpload, audit.OutcomeSuccess); !ok ||
		ev.Details["number"] == "" || ev.Details["sha256"] == "" {
		t.Errorf("upload event = %+v", ev)
	}

	// The same name again, the same content again, another name.
	if _, err := svc.Create(ctx, e.ada, templateZip(t, name, "Hi {name}")); !errors.Is(err, templates.ErrNameTaken) {
		t.Errorf("name taken: %v", err)
	}
	var dup *templates.DuplicateError
	if _, err := svc.AddVersion(ctx, e.ada, v1.TemplateID, templateZip(t, name, "Hello {name}")); !errors.As(err, &dup) || dup.Number != 1 {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := svc.AddVersion(ctx, e.ada, v1.TemplateID, templateZip(t, uniqueName(t), "Hello {name}")); !errors.Is(err, templates.ErrNameMismatch) {
		t.Errorf("mismatch: %v", err)
	}
	var ie *templates.InvalidError
	if _, err := svc.AddVersion(ctx, e.ada, v1.TemplateID, []byte("not a zip")); !errors.As(err, &ie) {
		t.Errorf("invalid: %v", err)
	}
	v2, err := svc.AddVersion(ctx, e.ada, v1.TemplateID, templateZip(t, name, "Hi {name}"))
	if err != nil {
		t.Fatal(err)
	}
	if v2.Number != 2 || bytes.Equal(v2.SHA256, v1.SHA256) {
		t.Errorf("version 2 = %+v", v2)
	}

	// The stored files come back exactly; a changed file is refused.
	_, files, err := svc.Open(ctx, v1.TemplateID, v1.ID)
	if err != nil || !strings.Contains(string(files["main.typ"]), "pentmax/i18n.typ") {
		t.Fatalf("open: %v", err)
	}
	stored := filepath.Join(e.dir, blobPath(v2.ID))
	orig, err := os.ReadFile(stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stored, append(bytes.Clone(orig[:len(orig)-1]), orig[len(orig)-1]^1), 0o600); err != nil { //nolint:gosec // G703: a test temp dir.
		t.Fatal(err)
	}
	if _, _, err := svc.Open(ctx, v2.TemplateID, v2.ID); !errors.Is(err, templates.ErrCorrupt) {
		t.Errorf("changed file: %v", err)
	}
	if err := os.Remove(stored); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Open(ctx, v2.TemplateID, v2.ID); !errors.Is(err, templates.ErrCorrupt) {
		t.Errorf("missing file: %v", err)
	}

	// A used version stays; an unused one goes; the template goes with its
	// last version.
	e.inUse[v1.ID] = true
	if err := svc.Delete(ctx, e.ada, v1.TemplateID, v1.ID); !errors.Is(err, templates.ErrInUse) {
		t.Errorf("in use: %v", err)
	}
	listed := find(t, svc, v1.TemplateID)
	if listed == nil || !listed.Versions[1].InUse {
		t.Errorf("list does not mark the used version: %+v", listed)
	}
	if err := svc.Delete(ctx, e.ada, v2.TemplateID, v2.ID); err != nil {
		t.Fatal(err)
	}
	delete(e.inUse, v1.ID)
	if err := svc.Delete(ctx, e.ada, v1.TemplateID, v1.ID); err != nil {
		t.Fatal(err)
	}
	if find(t, svc, v1.TemplateID) != nil {
		t.Error("the template outlived its last version")
	}
	if _, err := os.Stat(filepath.Join(e.dir, blobPath(v1.ID))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the deleted version's file remains: %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportTemplateDelete, audit.OutcomeSuccess); !ok || ev.Details["template_deleted"] == "" {
		t.Errorf("delete event = %+v", ev)
	}
	// The name is free again.
	if _, err := svc.Create(ctx, e.ada, templateZip(t, name, "Hello {name}")); err != nil {
		t.Errorf("name after deletion: %v", err)
	}
}

func find(t *testing.T, svc *templates.Service, tid id.ID) *templates.Template {
	t.Helper()
	ts, err := svc.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i := range ts {
		if ts[i].ID == tid {
			return &ts[i]
		}
	}
	return nil
}

// blobPath mirrors the volume backend's layout (storage.Volume).
func blobPath(vid id.ID) string {
	k := hex.EncodeToString(vid[:])
	return filepath.Join(k[len(k)-2:], k)
}

// TestBuiltins: installing twice adds nothing; built-in versions cannot be
// deleted or extended.
func TestBuiltins(t *testing.T) {
	e, svc := newEnv(t, nil)
	ctx := t.Context()
	for range 2 {
		if err := svc.InstallBuiltins(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ts, err := svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var def *templates.Template
	for i := range ts {
		if ts[i].Name == "default" {
			def = &ts[i]
		}
	}
	if def == nil || !def.Builtin || len(def.Versions) != 1 || def.Versions[0].UploadedBy.Valid {
		t.Fatalf("default = %+v", def)
	}
	v := def.Versions[0]
	if err := svc.Delete(ctx, e.ada, v.TemplateID, v.ID); !errors.Is(err, templates.ErrBuiltin) {
		t.Errorf("delete built-in: %v", err)
	}
	var buf bytes.Buffer
	if err := templates.WriteZip(&buf, templates.Builtins()["default"]); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddVersion(ctx, e.ada, v.TemplateID, buf.Bytes()); !errors.Is(err, templates.ErrBuiltin) {
		t.Errorf("upload to built-in: %v", err)
	}
	if _, err := svc.Create(ctx, e.ada, buf.Bytes()); !errors.Is(err, templates.ErrNameTaken) {
		t.Errorf("upload a copy named default: %v", err)
	}
}

// TestSweepOrphans: files without a version go after the grace period,
// files of versions stay.
func TestSweepOrphans(t *testing.T) {
	t.Parallel()
	e, svc := newEnv(t, nil)
	ctx := t.Context()
	v, err := svc.Create(ctx, e.ada, templateZip(t, uniqueName(t), "Hello {name}"))
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	key := hex.EncodeToString(orphan[:])
	if err := e.store.Put(ctx, key, strings.NewReader("copied by hand"), int64(len("copied by hand"))); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.SweepOrphans(ctx, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Errorf("within the grace period: %d, %v", n, err)
	}
	if n, err := svc.SweepOrphans(ctx, time.Now().Add(time.Minute)); err != nil || n != 1 {
		t.Errorf("after the grace period: %d, %v", n, err)
	}
	if _, _, err := svc.Open(ctx, v.TemplateID, v.ID); err != nil {
		t.Errorf("the version's file was swept: %v", err)
	}
}

// TestPreview renders the built-in template with the sample data through
// the real renderer.
func TestPreview(t *testing.T) {
	t.Parallel()
	_, svc := newEnv(t, rendertest.Client(t, 64<<20))
	ctx := t.Context()
	if err := svc.InstallBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	ts, err := svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var v templates.Version
	for _, x := range ts {
		if x.Name == "default" {
			v = x.Versions[0]
		}
	}
	var pdf bytes.Buffer
	got, err := svc.Preview(ctx, v.TemplateID, v.ID, "de", render.FormatPDF, &pdf)
	if err != nil {
		var re *render.Error
		if errors.As(err, &re) {
			t.Fatalf("render: %s\n%s", re.Code, re.Diagnostics)
		}
		t.Fatal(err)
	}
	text, err := pdftext.Text(pdf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != v.ID || !strings.Contains(text, "Sample web application test") {
		t.Errorf("preview text:\n%s", text)
	}
	if _, err := svc.Preview(ctx, v.TemplateID, v.ID, "fr", render.FormatPDF, io.Discard); !errors.Is(err, templates.ErrUnknownLocale) {
		t.Errorf("unconfigured locale: %v", err)
	}
}

// TestPreviewDOCX renders the DOCX preview of both built-in templates
// through the real renderer: a checked package with the built-in
// reference document's styles, the sample's texts and the preview's date.
func TestPreviewDOCX(t *testing.T) {
	t.Parallel()
	rendertest.Pandoc(t)
	e, svc := newEnv(t, rendertest.Client(t, 64<<20))
	ctx := t.Context()
	if err := svc.InstallBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	ts, err := svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, want string }{
		{"default", "Sample web application test"},
		{"retest", report.SampleOriginalSHA256},
	} {
		var v templates.Version
		for _, x := range ts {
			if x.Name == tc.name {
				v = x.Versions[0]
			}
		}
		var out bytes.Buffer
		if _, err := svc.Preview(ctx, v.TemplateID, v.ID, "en", render.FormatDOCX, &out); err != nil {
			var re *render.Error
			if errors.As(err, &re) {
				t.Fatalf("%s: render: %s\n%s", tc.name, re.Code, re.Diagnostics)
			}
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := docx.Check(out.Bytes(), docx.Output); err != nil {
			t.Fatalf("%s: %v", tc.name, docx.Problems(err))
		}
		zr, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
		if err != nil {
			t.Fatal(err)
		}
		part := func(name string) string {
			f, err := zr.Open(name)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			defer func() { _ = f.Close() }()
			b, _ := io.ReadAll(f)
			return string(b)
		}
		doc, styles, core := part("word/document.xml"), part("word/styles.xml"), part("docProps/core.xml")
		if !strings.Contains(doc, tc.want) || !strings.Contains(doc, `w:val="PentmaxContentsTitle"`) {
			t.Errorf("%s: the document lacks the sample or the contents", tc.name)
		}
		if !strings.Contains(styles, `w:styleId="PentmaxSeverityHigh"`) {
			t.Errorf("%s: the built-in reference document's styles are missing", tc.name)
		}
		if strings.Contains(core, "1970") {
			t.Errorf("%s: the DOCX keeps Pandoc's fixed date: %s", tc.name, core)
		}
	}

	// An uploaded template with a declared section: the preview
	// shows it with the sample data.
	files := maps.Clone(templates.Builtins()["default"])
	var en map[string]string
	if err := json.Unmarshal(files["i18n/en.json"], &en); err != nil {
		t.Fatal(err)
	}
	en["custom.critical.title"] = "Declared critical findings"
	b, _ := json.Marshal(en)
	files["i18n/en.json"] = b
	files[templates.ManifestFile] = []byte(`{"format":1,"name":"` + uniqueName(t) + `","title":"Declared","data_schema":1,"docx_sections":[` +
		`{"position":"after:summary","title":"custom.critical.title","findings":{"severity":["critical","high"]}}]}`)
	var zb bytes.Buffer
	if err := templates.WriteZip(&zb, files); err != nil {
		t.Fatal(err)
	}
	v, err := svc.Create(ctx, e.ada, zb.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := svc.Preview(ctx, v.TemplateID, v.ID, "en", render.FormatDOCX, &out); err != nil {
		t.Fatalf("declared section preview: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	f, err := zr.Open("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := io.ReadAll(f)
	_ = f.Close()
	if !strings.Contains(string(doc), "Declared critical findings") {
		t.Error("the declared section is not in the preview")
	}
}

// pdfRenderer returns a fixed document without a renderer service.
type pdfRenderer struct{}

func (pdfRenderer) Render(_ context.Context, _ render.Bundle, _ render.Params, dst io.Writer) (render.Result, error) {
	_, err := io.WriteString(dst, "%PDF-1.7 preview")
	return render.Result{}, err
}

// TestPreviewSharesTheRenderSlot: a preview waits while a report render
// holds the application's render slot, so a render and a preview never hold
// their bundles and documents at once.
func TestPreviewSharesTheRenderSlot(t *testing.T) {
	t.Parallel()
	e, _ := newEnv(t, nil)
	slot := render.NewSlot()
	svc := templates.New(templates.Options{
		DB: e.db, Audit: audittest.New(t, e.db, slog.New(slog.DiscardHandler), nil), Store: e.store, MaxBytes: 8 << 20, Locales: []string{"en"}, Renderer: pdfRenderer{},
		MaxBundleBytes: 64 << 20, Slot: slot,
	})
	ctx := t.Context()
	v, err := svc.Create(ctx, e.ada, templateZip(t, uniqueName(t), "Hello {name}"))
	if err != nil {
		t.Fatal(err)
	}
	release, err := slot.Acquire(ctx) // a report render in progress
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := svc.Preview(short, v.TemplateID, v.ID, "en", render.FormatPDF, io.Discard); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("preview while the slot is held: %v", err)
	}
	release()
	var out bytes.Buffer
	if _, err := svc.Preview(ctx, v.TemplateID, v.ID, "en", render.FormatPDF, &out); err != nil || !strings.HasPrefix(out.String(), "%PDF") {
		t.Fatalf("preview after release: %v, %q", err, out.String())
	}
	// The preview gave the slot back.
	again, err := slot.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	again()
}
