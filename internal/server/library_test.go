package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/vulnatrix"
)

// fakeLibrary answers with the error chosen by the test and records the
// input; the template it returns carries script payloads.
type fakeLibrary struct {
	err     error
	created library.NewTemplate
	updated library.Classification
	text    findings.TextInput
	locale  string
	version uint32
	from    [2]id.ID

	imported library.VulnatrixImport
}

func (f *fakeLibrary) template() library.Template {
	doc := markdown.Parse(xssBody)
	return library.Template{
		Summary: library.Summary{
			ID: scopedItem, Title: xssTitle, SourceLocale: "en", Locales: []string{"de", "en"},
			Severity: findings.SeverityHigh, Source: findings.SourceManual, Version: 7,
			CWE: &cwe.Entry{ID: 79, Name: "'Cross-site Scripting'"},
		},
		Translations: []library.Translation{
			{Locale: "de", Title: xssTitle, Description: xssBody, Docs: findings.Docs{Description: doc, Impact: doc, Recommendation: doc, References: doc}},
			{Locale: "en", Title: "T", Docs: findings.Docs{Description: doc, Impact: doc, Recommendation: doc, References: doc}},
		},
		CreatedBy: library.Ref{ID: testUserID, Name: "<b>pete</b>"},
	}
}

func (f *fakeLibrary) Locales() []string { return []string{"en", "de"} }

func (f *fakeLibrary) List(context.Context) ([]library.Summary, error) {
	return []library.Summary{f.template().Summary}, f.err
}

func (f *fakeLibrary) Get(context.Context, id.ID, id.ID) (library.Template, error) {
	return f.template(), f.err
}

func (f *fakeLibrary) Create(_ context.Context, _ audit.Actor, in library.NewTemplate) (library.Template, error) {
	f.created = in
	return f.template(), f.err
}

func (f *fakeLibrary) CreateFromFinding(_ context.Context, _ policy.InternalScope, _ audit.Actor, eid, fid id.ID) (library.Template, error) {
	f.from = [2]id.ID{eid, fid}
	return f.template(), f.err
}

func (f *fakeLibrary) Update(_ context.Context, _ audit.Actor, _ id.ID, v uint32, in library.Classification) (library.Template, error) {
	f.updated, f.version = in, v
	return f.template(), f.err
}

func (f *fakeLibrary) PutTranslation(_ context.Context, _ audit.Actor, _ id.ID, v uint32, locale string, in findings.TextInput) (library.Template, error) {
	f.text, f.locale, f.version = in, locale, v
	return f.template(), f.err
}

func (f *fakeLibrary) DeleteTranslation(_ context.Context, _ audit.Actor, _ id.ID, v uint32, locale string) (library.Template, error) {
	f.locale, f.version = locale, v
	return f.template(), f.err
}

func (f *fakeLibrary) ClearSourceChanged(_ context.Context, _ audit.Actor, _ id.ID, v uint32, locale string) (library.Template, error) {
	f.locale, f.version = locale, v
	return f.template(), f.err
}

func (f *fakeLibrary) PreviewVulnatrix(_ context.Context, _ audit.Actor, files vulnatrix.Files) (library.VulnatrixPreview, error) {
	f.imported = library.VulnatrixImport{Files: files}
	return library.VulnatrixPreview{
		Release: &vulnatrix.Release{Version: "0.2.0", CWEVersion: "5.1", ChecksumsSHA256: "ab"}, VerifyCommand: "cosign",
		Items: []library.VulnatrixItem{{
			Item: vulnatrix.Item{ID: "VX-A-01", CWE: 693, Text: findings.TextInput{Title: xssTitle, Description: xssBody}, Note: findings.InternalNote{
				CWE: 693, CWERationale: xssTitle, TypicalCVSS: &findings.TypicalCVSS{Vector: "CVSS:4.0/AV:N", Rationale: xssTitle},
			}},
			Status: library.VulnatrixChanged, Changes: []string{"title"}, SourceChanged: true,
			Template: &library.VulnatrixTemplate{ID: scopedItem, Version: 7, Release: "0.1.0", Severity: "high", Text: findings.TextInput{Title: "Old"}},
		}},
	}, f.err
}

func (f *fakeLibrary) ImportVulnatrix(_ context.Context, _ audit.Actor, in library.VulnatrixImport) (library.VulnatrixResult, error) {
	f.imported = in
	return library.VulnatrixResult{Created: 2, Confirmed: 1}, f.err
}

func (f *fakeLibrary) Delete(_ context.Context, _ audit.Actor, _ id.ID, v uint32) error {
	f.version = v
	return f.err
}

func newLibraryEnv(t *testing.T) (*authEnv, *fakeLibrary) {
	t.Helper()
	fake := newFakeAuth()
	fake.sessions[tokenPentester] = identity.Principal{
		UserID: testUserID, Email: "pete@example.test", Role: identity.RolePentester, State: identity.StateFull,
	}
	fl := &fakeLibrary{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Library: fl, SPA: testSPA(),
	})
	return &authEnv{h: s.Handler(), fake: fake, srv: s}, fl
}

const libraryBase = "/api/internal/library/templates"

func TestReportLocales(t *testing.T) {
	t.Parallel()
	e, _ := newLibraryEnv(t)
	rec := e.do(t, http.MethodGet, "/api/internal/report-locales", "", withCookie(tokenPentester))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"fallback":"en","locales":["en","de"]}`+"\n" {
		t.Errorf("locales = %d %s", rec.Code, rec.Body)
	}
}

// TestTemplateResponsesAreInert: payloads in titles, text and names leave
// the API only JSON-escaped.
func TestTemplateResponsesAreInert(t *testing.T) {
	t.Parallel()
	e, _ := newLibraryEnv(t)
	for _, target := range []string{libraryBase, libraryBase + "/" + scopedItem.String()} {
		rec := e.do(t, http.MethodGet, target, "", withCookie(tokenPentester))
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("GET %s = %d %s", target, rec.Code, rec.Body)
		}
		if strings.ContainsAny(rec.Body.String(), "<>") {
			t.Errorf("unescaped markup in %s", rec.Body)
		}
	}
	rec := e.do(t, http.MethodGet, libraryBase+"/"+scopedItem.String(), "", withCookie(tokenPentester))
	if rec.Header().Get("ETag") != `"7"` {
		t.Errorf("ETag = %q", rec.Header().Get("ETag"))
	}
}

func TestTemplateRequests(t *testing.T) {
	t.Parallel()
	e, fl := newLibraryEnv(t)
	body := `{"locale":"de","title":"T","severity":"low","cvss":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","severity_reason":"r","cwe":79,` +
		`"description":"d","impact":"i","recommendation":"m","references":"x"}`
	if rec := e.do(t, http.MethodPost, libraryBase, body, withCookie(tokenPentester)); rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	c := fl.created
	if c.Locale != "de" || c.Severity.Severity != "low" || !strings.HasPrefix(c.Severity.CVSS, "CVSS:3.1/") || c.Severity.Reason != "r" ||
		c.CWE == nil || *c.CWE != 79 ||
		c.Text.Title != "T" || c.Text.Description != "d" || c.Text.Impact != "i" || c.Text.Recommendation != "m" || c.Text.References != "x" {
		t.Errorf("created = %+v", c)
	}
	item := libraryBase + "/" + scopedItem.String()
	if rec := e.do(t, http.MethodPut, item, `{"severity":"high"}`, withCookie(tokenPentester)); rec.Code != http.StatusPreconditionRequired {
		t.Errorf("PUT without If-Match = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodPut, item, `{"severity":"high"}`, withCookie(tokenPentester), withHeader("If-Match", `"3"`)); rec.Code != http.StatusOK ||
		fl.version != 3 || fl.updated.Severity.Severity != "high" || fl.updated.CWE != nil {
		t.Errorf("PUT = %d, %d %+v", rec.Code, fl.version, fl.updated)
	}
	// 0 clears the CWE; it reaches the service as given.
	if rec := e.do(t, http.MethodPut, item, `{"severity":"high","cwe":0}`, withCookie(tokenPentester), withHeader("If-Match", `"3"`)); rec.Code != http.StatusOK ||
		fl.updated.CWE == nil || *fl.updated.CWE != 0 {
		t.Errorf("PUT cwe 0 = %d, %+v", rec.Code, fl.updated)
	}
	for _, bad := range []string{`"79"`, `7.5`, `[79]`} {
		if rec := e.do(t, http.MethodPut, item, `{"severity":"high","cwe":`+bad+`}`, withCookie(tokenPentester), withHeader("If-Match", `"3"`)); rec.Code != http.StatusBadRequest {
			t.Errorf("PUT cwe %s = %d", bad, rec.Code)
		}
	}
	tr := item + "/translations/pt-BR"
	if rec := e.do(t, http.MethodPut, tr, `{"title":"Título"}`, withCookie(tokenPentester), withHeader("If-Match", `"4"`)); rec.Code != http.StatusOK ||
		fl.locale != "pt-BR" || fl.text.Title != "Título" || fl.version != 4 {
		t.Errorf("PUT translation = %d %q %+v", rec.Code, fl.locale, fl.text)
	}
	if rec := e.do(t, http.MethodDelete, item+"/translations/de", "", withCookie(tokenPentester), withHeader("If-Match", `"5"`)); rec.Code != http.StatusOK ||
		fl.locale != "de" || fl.version != 5 {
		t.Errorf("DELETE translation = %d %q", rec.Code, fl.locale)
	}
	// Locales that are not canonical tags never reach the service.
	fl.locale = ""
	for _, bad := range []string{"EN", "en-us", "en_US", "x", "de-u-co-phonebk"} {
		if rec := e.do(t, http.MethodPut, item+"/translations/"+bad, `{"title":"T"}`, withCookie(tokenPentester), withHeader("If-Match", `"1"`)); rec.Code != http.StatusBadRequest {
			t.Errorf("locale %q = %d", bad, rec.Code)
		}
	}
	if fl.locale != "" {
		t.Errorf("invalid locale reached the service: %q", fl.locale)
	}
	// Only admins delete templates (route policy).
	if rec := e.do(t, http.MethodDelete, item, "", withCookie(tokenPentester), withHeader("If-Match", `"6"`)); rec.Code != http.StatusNotFound {
		t.Errorf("DELETE as pentester = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodDelete, item, "", withCookie(tokenAdmin), withHeader("If-Match", `"6"`)); rec.Code != http.StatusNoContent || fl.version != 6 {
		t.Errorf("DELETE as admin = %d", rec.Code)
	}
	// Saving a finding as a template names the engagement and the finding.
	save := "/api/internal/engagements/" + scopedOwn.String() + "/findings/" + scopedItem.String() + "/template"
	if rec := e.do(t, http.MethodPost, save, "", withCookie(tokenPentester)); rec.Code != http.StatusCreated || fl.from != [2]id.ID{scopedOwn, scopedItem} {
		t.Errorf("save as template = %d %v", rec.Code, fl.from)
	}
	if rec := e.do(t, http.MethodPost, libraryBase, `{"title":"T","tags":["x"]}`, withCookie(tokenPentester)); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown member = %d", rec.Code)
	}
}

func TestTemplateErrors(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{&library.FieldError{Field: "locale", Reason: library.ReasonUnknownLocale}, http.StatusBadRequest, codeInvalidField},
		{library.ErrNotFound, http.StatusNotFound, ""},
		{library.ErrVersionMismatch, http.StatusPreconditionFailed, codeVersionMismatch},
		{library.ErrTooMany, http.StatusConflict, codeTooManyRecords},
		{library.ErrTooManyTranslations, http.StatusConflict, codeTooManyRecords},
		{library.ErrSourceTranslation, http.StatusConflict, codeSourceTranslation},
		{library.ErrEvidenceReferences, http.StatusConflict, codeEvidenceReferenced},
		{library.ErrLocaleNotEnabled, http.StatusConflict, codeLocaleNotEnabled},
		{context.Canceled, http.StatusServiceUnavailable, ""},
	} {
		e, fl := newLibraryEnv(t)
		fl.err = c.err
		rec := e.do(t, http.MethodPut, libraryBase+"/"+scopedItem.String()+"/translations/de", `{"title":"T"}`,
			withCookie(tokenPentester), withHeader("If-Match", `"1"`))
		var p map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if code, _ := p["code"].(string); rec.Code != c.status || code != c.code {
			t.Errorf("%v: %d %v", c.err, rec.Code, p)
		}
	}
}

// TestFindingFromTemplate: the template ID reaches the service; an unknown
// template is a field error, not a 404 (the engagement exists).
func TestFindingFromTemplate(t *testing.T) {
	t.Parallel()
	e, ff := newFindingsEnv(t)
	path := findingsBase + "/from-template"
	body := `{"template_id":"` + scopedOwn.String() + `"}`
	if rec := e.do(t, http.MethodPost, path, body, withCookie(tokenPentester)); rec.Code != http.StatusCreated || ff.template != scopedOwn {
		t.Errorf("from template = %d %s", rec.Code, rec.Body)
	}
	ff.err = findings.ErrTemplateNotFound
	rec := e.do(t, http.MethodPost, path, body, withCookie(tokenPentester))
	var p map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if rec.Code != http.StatusBadRequest || p["field"] != "template_id" || p["reason"] != reasonUnknownTemplate {
		t.Errorf("unknown template = %d %v", rec.Code, p)
	}
	if rec := e.do(t, http.MethodPost, path, `{"template_id":"nope"}`, withCookie(tokenPentester)); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed ID = %d", rec.Code)
	}
	// translation_needed passes through an update.
	ff.err = nil
	if rec := e.do(t, http.MethodPut, findingsBase+"/"+scopedItem.String(), `{"title":"T","severity":"low","translation_needed":false}`,
		withCookie(tokenPentester), withHeader("If-Match", `"1"`)); rec.Code != http.StatusOK ||
		ff.input.TranslationNeeded == nil || *ff.input.TranslationNeeded {
		t.Errorf("translation_needed = %d %+v", rec.Code, ff.input.TranslationNeeded)
	}
}
