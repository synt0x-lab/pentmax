package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/templates"
)

// fakeTemplates records uploads and answers with err.
type fakeTemplates struct {
	mu       sync.Mutex
	uploaded [][]byte
	err      error
	version  templates.Version
	files    map[string][]byte
	pdf      string
	locale   string
	format   render.Format
	noRender bool
}

func (f *fakeTemplates) List(context.Context) ([]templates.Template, error) {
	return []templates.Template{{ID: f.version.TemplateID, Name: f.version.Name, Versions: []templates.Version{f.version}}}, f.err
}

func (f *fakeTemplates) Create(_ context.Context, _ audit.Actor, b []byte) (templates.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploaded = append(f.uploaded, b)
	return f.version, f.err
}

func (f *fakeTemplates) AddVersion(ctx context.Context, a audit.Actor, _ id.ID, b []byte) (templates.Version, error) {
	return f.Create(ctx, a, b)
}

func (f *fakeTemplates) Delete(context.Context, audit.Actor, id.ID, id.ID) error { return f.err }

func (f *fakeTemplates) Open(context.Context, id.ID, id.ID) (templates.Version, map[string][]byte, error) {
	return f.version, f.files, f.err
}

func (f *fakeTemplates) RecordDownload(context.Context, audit.Actor, templates.Version) {}

func (f *fakeTemplates) Preview(_ context.Context, _, _ id.ID, locale string, format render.Format, dst io.Writer) (templates.Version, error) {
	f.mu.Lock()
	f.locale, f.format = locale, format
	f.mu.Unlock()
	if f.err != nil {
		return templates.Version{}, f.err
	}
	_, _ = io.WriteString(dst, f.pdf)
	return f.version, nil
}

func (f *fakeTemplates) MaxBytes() int64        { return 1 << 20 }
func (f *fakeTemplates) PreviewAvailable() bool { return !f.noRender }

func templatesEnv(t *testing.T, f *fakeTemplates) *authEnv {
	t.Helper()
	fake := newFakeAuth()
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, SPA: testSPA(), ReportTemplates: f,
	})
	return &authEnv{h: s.Handler(), fake: fake, srv: s}
}

func testVersion(t *testing.T) templates.Version {
	t.Helper()
	tid, vid := newTestID(t), newTestID(t)
	return templates.Version{
		ID: vid, TemplateID: tid, Name: "acme", Number: 3, Title: "ACME", SHA256: bytes.Repeat([]byte{0xab}, 32),
		Locales: []string{"en"}, Warnings: []templates.Problem{{File: "i18n/de.json", Message: "2 messages fall back to en"}},
	}
}

func newTestID(t *testing.T) id.ID {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func problemMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("not a problem: %s", body)
	}
	return p
}

func TestReportTemplateUpload(t *testing.T) {
	t.Parallel()
	f := &fakeTemplates{version: testVersion(t)}
	e := templatesEnv(t, f)
	octet := withHeader("Content-Type", "application/octet-stream")

	rec := e.do(t, http.MethodPost, "/api/internal/report-templates", "PK-zip", withCookie(tokenAdmin), octet)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	var v internalapi.ReportTemplateVersion
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Number != 3 || v.Sha256 != strings.Repeat("ab", 32) || len(v.Warnings) != 1 || v.DeleteBlocked != nil || v.UploadedBy != nil {
		t.Errorf("version = %s", rec.Body)
	}
	if len(f.uploaded) != 1 || string(f.uploaded[0]) != "PK-zip" {
		t.Errorf("uploaded = %q", f.uploaded)
	}

	// JSON is not an upload (the authorization matrix covers who may call).
	if rec := e.do(t, http.MethodPost, "/api/internal/report-templates", "{}", withCookie(tokenAdmin)); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("JSON body: %d", rec.Code)
	}
	// Larger than the template limit (not server.max_body_bytes).
	big := strings.Repeat("x", 1<<20+1)
	if rec := e.do(t, http.MethodPost, "/api/internal/report-templates", big, withCookie(tokenAdmin), octet); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too large: %d", rec.Code)
	}
	mid := strings.Repeat("x", 2<<19-10) // above max_body_bytes (1 MiB) is fine up to the template limit
	if rec := e.do(t, http.MethodPost, "/api/internal/report-templates/"+f.version.TemplateID.String()+"/versions", mid,
		withCookie(tokenAdmin), octet); rec.Code != http.StatusCreated {
		t.Errorf("new version: %d %s", rec.Code, rec.Body)
	}
}

func TestReportTemplateErrors(t *testing.T) {
	t.Parallel()
	octet := withHeader("Content-Type", "application/octet-stream")
	for name, tc := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"invalid": {
			&templates.InvalidError{Problems: []templates.Problem{{File: "main.typ", Line: 3, Message: `"eval" is not allowed`}}},
			http.StatusBadRequest, codeTemplateInvalid,
		},
		"taken":     {templates.ErrNameTaken, http.StatusConflict, codeTemplateNameTaken},
		"mismatch":  {templates.ErrNameMismatch, http.StatusConflict, codeTemplateNameMismatch},
		"duplicate": {&templates.DuplicateError{Number: 2}, http.StatusConflict, codeTemplateDuplicate},
		"builtin":   {templates.ErrBuiltin, http.StatusConflict, codeTemplateBuiltin},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := templatesEnv(t, &fakeTemplates{err: tc.err})
			rec := e.do(t, http.MethodPost, "/api/internal/report-templates", "PK", withCookie(tokenAdmin), octet)
			p := problemMap(t, rec.Body.Bytes())
			if rec.Code != tc.status || p["code"] != tc.code {
				t.Fatalf("got %d %s", rec.Code, rec.Body)
			}
			switch name {
			case "invalid":
				ps, _ := p["problems"].([]any)
				first, _ := ps[0].(map[string]any)
				if len(ps) != 1 || first["file"] != "main.typ" || first["line"] != float64(3) {
					t.Errorf("problems = %v", p["problems"])
				}
			case "duplicate":
				if p["number"] != float64(2) {
					t.Errorf("number = %v", p["number"])
				}
			}
		})
	}
}

// TestReportTemplateDeleteInUse: a used version answers 409 and says why.
func TestReportTemplateDeleteInUse(t *testing.T) {
	t.Parallel()
	v := testVersion(t)
	path := "/api/internal/report-templates/" + v.TemplateID.String() + "/versions/" + v.ID.String()
	e := templatesEnv(t, &fakeTemplates{err: templates.ErrInUse})
	rec := e.do(t, http.MethodDelete, path, "", withCookie(tokenAdmin))
	p := problemMap(t, rec.Body.Bytes())
	detail, _ := p["detail"].(string)
	if rec.Code != http.StatusConflict || p["code"] != codeTemplateInUse || !strings.Contains(detail, "reproduce") {
		t.Errorf("got %d %s", rec.Code, rec.Body)
	}
	if rec := templatesEnv(t, &fakeTemplates{}).do(t, http.MethodDelete, path, "", withCookie(tokenAdmin)); rec.Code != http.StatusNoContent {
		t.Errorf("unused: %d", rec.Code)
	}
}

func TestReportTemplateListMarksBlockedVersions(t *testing.T) {
	t.Parallel()
	v := testVersion(t)
	v.InUse = true
	rec := templatesEnv(t, &fakeTemplates{version: v, noRender: true}).do(t, http.MethodGet, "/api/internal/report-templates", "", withCookie(tokenAdmin))
	var got internalapi.ReportTemplateList
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.PreviewAvailable || got.MaxBytes != 1<<20 || len(got.Items) != 1 {
		t.Fatalf("list = %s", rec.Body)
	}
	if b := got.Items[0].Versions[0].DeleteBlocked; b == nil || *b != internalapi.InUse {
		t.Errorf("delete_blocked = %v", b)
	}
}

func TestReportTemplateDownload(t *testing.T) {
	t.Parallel()
	v := testVersion(t)
	f := &fakeTemplates{version: v, files: map[string][]byte{"main.typ": []byte("hello"), "i18n/en.json": []byte("{}")}}
	rec := templatesEnv(t, f).do(t, http.MethodGet, "/api/internal/report-templates/"+v.TemplateID.String()+"/versions/"+v.ID.String()+"/content", "",
		withCookie(tokenAdmin))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), `attachment; filename="acme-v3.zip"`) ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("got %d %v", rec.Code, rec.Header())
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil || len(zr.File) != 2 {
		t.Fatalf("zip: %v", err)
	}
	if rec := templatesEnv(t, &fakeTemplates{err: templates.ErrCorrupt}).do(t, http.MethodGet,
		"/api/internal/report-templates/"+v.TemplateID.String()+"/versions/"+v.ID.String()+"/content", "", withCookie(tokenAdmin)); rec.Code != http.StatusInternalServerError ||
		problemMap(t, rec.Body.Bytes())["code"] != codeTemplateUnavailable {
		t.Errorf("corrupt: %d %s", rec.Code, rec.Body)
	}
}

func TestReportTemplatePreview(t *testing.T) {
	t.Parallel()
	v := testVersion(t)
	path := "/api/internal/report-templates/" + v.TemplateID.String() + "/versions/" + v.ID.String() + "/preview"
	f := &fakeTemplates{version: v, pdf: "%PDF-1.7 preview"}
	rec := templatesEnv(t, f).do(t, http.MethodPost, path, `{"locale":"de"}`, withCookie(tokenAdmin))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != render.ContentTypePDF || rec.Body.String() != f.pdf ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "acme-v3-preview-de.pdf") {
		t.Fatalf("got %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if f.locale != "de" || f.format != render.FormatPDF {
		t.Errorf("locale = %q, format = %q", f.locale, f.format)
	}
	// The DOCX of the template.
	rec = templatesEnv(t, f).do(t, http.MethodPost, path, `{"locale":"de","format":"docx"}`, withCookie(tokenAdmin))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != render.ContentTypeDOCX ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "acme-v3-preview-de.docx") || f.format != render.FormatDOCX {
		t.Fatalf("DOCX: got %d %v", rec.Code, rec.Header())
	}
	for _, body := range []string{`{"locale":"de","format":"odt"}`, `{"locale":"de","format":""}`, `{"locale":"de","format":1}`} {
		if rec := templatesEnv(t, f).do(t, http.MethodPost, path, body, withCookie(tokenAdmin)); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, rec.Code)
		}
	}
	for name, tc := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"compile error":  {&render.Error{Code: render.CodeCompileError, Diagnostics: "error: no message \"x\""}, http.StatusUnprocessableEntity, codeRenderFailed},
		"timeout":        {&render.Error{Code: render.CodeTimeout}, http.StatusUnprocessableEntity, codeRenderFailed},
		"busy":           {&render.Error{Code: render.CodeBusy}, http.StatusServiceUnavailable, codeRendererUnavailable},
		"unreachable":    {&render.Error{Code: render.CodeUnavailable, Detail: "dial 10.0.0.1"}, http.StatusServiceUnavailable, codeRendererUnavailable},
		"not configured": {templates.ErrNoRenderer, http.StatusServiceUnavailable, codeRendererNotConfigured},
		"unknown locale": {templates.ErrUnknownLocale, http.StatusBadRequest, codeInvalidField},
		"no pandoc":      {&render.Error{Code: render.CodeUnsupported}, http.StatusUnprocessableEntity, codeRenderFailed},
		"docx invalid":   {&render.Error{Code: templates.CodeDOCXInvalid, Diagnostics: "macro"}, http.StatusUnprocessableEntity, codeRenderFailed},
	} {
		rec := templatesEnv(t, &fakeTemplates{err: tc.err}).do(t, http.MethodPost, path, `{"locale":"de"}`, withCookie(tokenAdmin))
		p := problemMap(t, rec.Body.Bytes())
		if rec.Code != tc.status || p["code"] != tc.code {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
		if name == "compile error" && p["diagnostics"] != `error: no message "x"` {
			t.Errorf("diagnostics = %v", p["diagnostics"])
		}
		if strings.Contains(rec.Body.String(), "10.0.0.1") {
			t.Errorf("%s: leaks details: %s", name, rec.Body)
		}
	}
	if rec := templatesEnv(t, f).do(t, http.MethodPost, path, `{"locale":"de","x":1}`, withCookie(tokenAdmin)); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", rec.Code)
	}
}
