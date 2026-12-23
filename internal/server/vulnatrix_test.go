package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/vulnatrix"
)

const vulnatrixBase = "/api/internal/library/vulnatrix"

const vulnatrixFiles = `{"dataset":"e30=","schema":"W10=","checksums":"eA=="}`

func newVulnatrixEnv(t *testing.T) (*authEnv, *fakeLibrary) {
	t.Helper()
	e, fl := newLibraryEnv(t)
	e.fake.sessions[tokenPentester] = identity.Principal{UserID: testUserID, Role: identity.RoleAdmin, State: identity.StateFull}
	return e, fl
}

func TestVulnatrixPreview(t *testing.T) {
	t.Parallel()
	e, fl := newVulnatrixEnv(t)
	rec := e.do(t, http.MethodPost, vulnatrixBase+"/preview", vulnatrixFiles, withCookie(tokenPentester))
	if rec.Code != http.StatusOK || strings.ContainsAny(rec.Body.String(), "<>") {
		t.Fatalf("preview = %d %s", rec.Code, rec.Body)
	}
	if f := fl.imported.Files; string(f.Dataset) != "{}" || string(f.Schema) != "[]" || string(f.Checksums) != "x" {
		t.Errorf("files = %+v", f)
	}
	var out struct {
		CWEVersion string `json:"cwe_version"`
		Pinned     string `json:"pinned_cwe_version"`
		Items      []struct {
			CWE struct {
				Warnings []string `json:"warnings"`
			} `json:"cwe"`
			Note struct {
				Rationale string          `json:"cwe_rationale"`
				Typical   json.RawMessage `json:"typical_cvss"`
			} `json:"note"`
			Template struct {
				Version int `json:"version"`
			} `json:"template"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// The warning and its reason arrive together.
	if it := out.Items[0]; out.CWEVersion != "5.1" || out.Pinned != "5.0" || len(it.CWE.Warnings) != 1 || it.CWE.Warnings[0] != "discouraged" ||
		it.Note.Rationale != xssTitle || it.Note.Typical == nil || it.Template.Version != 7 {
		t.Errorf("preview = %s", rec.Body)
	}
}

func TestVulnatrixImportRequest(t *testing.T) {
	t.Parallel()
	e, fl := newVulnatrixEnv(t)
	send := func(body string) int {
		return e.do(t, http.MethodPost, vulnatrixBase+"/import", body, withCookie(tokenPentester)).Code
	}
	if code := send(`{"files":` + vulnatrixFiles + `,"signature_confirmed":true,"items":[{"id":"VX-A-01","action":"create","severity":"low"},` +
		`{"id":"VX-A-02","action":"overwrite","template_version":3}]}`); code != http.StatusOK {
		t.Fatalf("import = %d", code)
	}
	want := []library.VulnatrixDecision{
		{ID: "VX-A-01", Action: library.ActionCreate, Severity: "low"}, {ID: "VX-A-02", Action: library.ActionOverwrite, TemplateVersion: 3},
	}
	if d := fl.imported.Decisions; !fl.imported.SignatureConfirmed || len(d) != 2 || d[0] != want[0] || d[1] != want[1] {
		t.Errorf("import = %+v", fl.imported)
	}
	for _, body := range []string{
		`{}x`, `{"files":{"dataset":"%"}}`, `{"files":` + vulnatrixFiles + `,"items":[{"id":"VX-A-01","action":"update","template_version":-1}]}`,
		`{"files":` + vulnatrixFiles + `,"items":[{"id":"VX-A-01","action":"update","template_version":4294967297}]}`,
		`{"files":` + vulnatrixFiles + `,"unknown":1}`,
		`{"files":` + vulnatrixFiles + `,"items":[` + strings.Repeat(`{"id":"x","action":"create"},`, maxVulnatrixDecisions) + `{"id":"x","action":"create"}]}`,
	} {
		if code := send(body); code != http.StatusBadRequest {
			t.Errorf("%.80s = %d, want 400", body, code)
		}
	}
}

func TestVulnatrixErrors(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		err    error
		status int
		want   string
	}{
		"file":    {&vulnatrix.FileError{File: "vulnatrix.json", Reason: "mismatch"}, 400, `"code":"release_invalid","field":"vulnatrix.json","reason":"mismatch"}`},
		"place":   {&vulnatrix.FileError{File: "vulnatrix.json", Reason: "invalid", Path: "findings[3].title"}, 400, `"fields":[{"field":"findings[3].title","reason":"invalid"}]`},
		"choice":  {&library.DecisionError{Problems: []library.DecisionProblem{{ID: "VX-A-01", Reason: "severity_required"}}}, 400, `"code":"decisions_invalid","fields":[{"field":"VX-A-01","reason":"severity_required"}]`},
		"stale":   {&library.StaleError{IDs: []string{"VX-A-01"}}, 409, `"code":"import_stale","fields":[{"field":"VX-A-01","reason":"changed"}]`},
		"library": {library.ErrTooMany, 409, `"code":"too_many_records"`},
	} {
		e, fl := newVulnatrixEnv(t)
		fl.err = tt.err
		rec := e.do(t, http.MethodPost, vulnatrixBase+"/import", `{"files":`+vulnatrixFiles+`}`, withCookie(tokenPentester))
		if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.want) {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body)
		}
	}
}

// Only these two routes take more than server.max_body_bytes, and not without
// a limit.
func TestVulnatrixBodyLimit(t *testing.T) {
	t.Parallel()
	e, _ := newVulnatrixEnv(t)
	body := func(n int) string { return `{"dataset":"` + strings.Repeat("A", n) + `","schema":"","checksums":""}` }
	for _, tt := range []struct {
		path string
		size int
		want int
	}{
		{vulnatrixBase + "/preview", 4 << 20, http.StatusOK},
		{vulnatrixBase + "/preview", 8 << 20, http.StatusRequestEntityTooLarge},
		{vulnatrixBase + "/import", 8 << 20, http.StatusRequestEntityTooLarge},
		{libraryBase, 4 << 20, http.StatusRequestEntityTooLarge},
	} {
		b := body(tt.size)
		if tt.path == libraryBase {
			b = `{"title":"` + strings.Repeat("A", tt.size) + `"}`
		}
		if rec := e.do(t, http.MethodPost, tt.path, b, withCookie(tokenPentester)); rec.Code != tt.want {
			t.Errorf("%s with %d bytes = %d, want %d", tt.path, tt.size, rec.Code, tt.want)
		}
	}
}

func TestClearSourceChangedRequest(t *testing.T) {
	t.Parallel()
	e, fl := newLibraryEnv(t)
	target := libraryBase + "/" + scopedItem.String() + "/translations/de/source-changed"
	if rec := e.do(t, http.MethodDelete, target, "", withCookie(tokenPentester)); rec.Code != http.StatusPreconditionRequired {
		t.Errorf("without If-Match = %d", rec.Code)
	}
	rec := e.do(t, http.MethodDelete, target, "", withCookie(tokenPentester), func(r *http.Request) { r.Header.Set("If-Match", `"7"`) })
	if rec.Code != http.StatusOK || fl.locale != "de" || fl.version != 7 {
		t.Errorf("clear = %d, locale %q, version %d", rec.Code, fl.locale, fl.version)
	}
}
