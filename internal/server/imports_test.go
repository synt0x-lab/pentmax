package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/toolimport"
)

// fakeImports records what reaches the service and answers err.
type fakeImports struct {
	noImports
	err  error
	got  []byte
	name string
	sel  toolimport.Selection
}

func (f *fakeImports) Create(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, name string, body io.Reader) (toolimport.Preview, error) {
	f.name = name
	var err error
	if f.got, err = io.ReadAll(body); err != nil {
		return toolimport.Preview{}, err
	}
	if f.err != nil {
		return toolimport.Preview{}, f.err
	}
	return toolimport.Preview{
		Summary: toolimport.Summary{
			ID: fileTestID, Tool: toolimport.ToolNessus, Filename: name, Findings: 1, Hosts: 1,
			CreatedBy: toolimport.Ref{ID: fileTestID, Name: "Pen Tester"},
		},
		Findings: []toolimport.FindingPreview{{
			Title: "Weak TLS", Severity: "medium", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
			Assets:   []toolimport.AssetPreview{{Asset: toolimport.Asset{Type: "ip", Value: "10.0.0.1", Ports: "443"}, Coverage: "not_in_scope"}},
			Selected: true,
		}, {Title: "Odd", Severity: "unknown", Problem: &toolimport.Problem{Field: "severity", Reason: "unknown_severity"}}},
		Hosts: []toolimport.HostPreview{{Host: toolimport.Host{Type: "ip", Value: "10.0.0.1", Ports: "443"}, Coverage: "not_in_scope"}},
	}, nil
}

func (f *fakeImports) Apply(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, sel toolimport.Selection) (toolimport.Applied, error) {
	f.sel = sel
	if f.err != nil {
		return toolimport.Applied{}, f.err
	}
	return toolimport.Applied{ScopeItemsAdded: len(sel.Hosts)}, nil
}

func (f *fakeImports) MaxBytes() int64 { return 4 << 20 }

const importBase = "/api/internal/engagements/01900000-0000-7000-8000-0000000000f2/imports"

func newImportServer(t *testing.T, im *fakeImports) *Server {
	t.Helper()
	sessions := matrixSessions{fileTestToken: {
		UserID: mustID("01900000-0000-7000-8000-0000000000f3"), Email: "p@example.test",
		Role: identity.RolePentester, State: identity.StateFull,
	}}
	return New(config.Default().Server, slog.New(slog.DiscardHandler), Options{Sessions: sessions, Imports: im})
}

func importRequest(t *testing.T, path, contentType string, body io.Reader) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, importBase+path, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	withCookie(fileTestToken)(req)
	return req
}

func TestImportUploadIsARawUpload(t *testing.T) {
	t.Parallel()

	im := &fakeImports{}
	s := newImportServer(t, im)
	big := bytes.Repeat([]byte(" "), 2<<20) // above the JSON body limit
	rec := serve(s, importRequest(t, "?filename=scan.nessus", "application/octet-stream", bytes.NewReader(big)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if len(im.got) != len(big) || im.name != "scan.nessus" {
		t.Errorf("service got %d bytes named %q", len(im.got), im.name)
	}
	var out struct {
		Import   map[string]any   `json:"import"`
		Findings []map[string]any `json:"findings"`
		Hosts    []map[string]any `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %q", err, rec.Body)
	}
	if out.Import["tool"] != "nessus" || len(out.Findings) != 2 || len(out.Hosts) != 1 {
		t.Fatalf("body = %s", rec.Body)
	}
	if out.Findings[0]["selected"] != true || out.Findings[0]["cvss"] == nil || out.Findings[0]["problem"] != nil {
		t.Errorf("first finding = %v", out.Findings[0])
	}
	if p, _ := out.Findings[1]["problem"].(map[string]any); p["reason"] != "unknown_severity" || out.Findings[1]["cvss"] != nil {
		t.Errorf("second finding = %v", out.Findings[1])
	}

	// Over the import limit: refused before the body is read.
	tooBig := bytes.Repeat([]byte(" "), 5<<20)
	if rec := serve(s, importRequest(t, "?filename=a.xml", "application/octet-stream", bytes.NewReader(tooBig))); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too large: status = %d", rec.Code)
	}
	// JSON and forms stay refused on the upload route.
	for _, ct := range []string{"application/json", "multipart/form-data; boundary=x", "text/xml"} {
		if rec := serve(s, importRequest(t, "?filename=a", ct, strings.NewReader("{}"))); rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s: status = %d, want 415", ct, rec.Code)
		}
	}
	// Apply keeps the JSON rule.
	path := "/" + fileTestID.String() + "/apply"
	if rec := serve(s, importRequest(t, path, "application/octet-stream", strings.NewReader("{}"))); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("apply with a raw body: status = %d, want 415", rec.Code)
	}
}

func TestImportErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
		check  func(p problem) bool
	}{
		{
			"file", &toolimport.FileError{Line: 7, Reason: toolimport.ReasonMalformed}, http.StatusUnprocessableEntity, codeImportInvalid,
			func(p problem) bool {
				return len(p.Rows) == 1 && p.Rows[0].Row == 7 && p.Rows[0].Field == "file" && p.Rows[0].Reason == "malformed"
			},
		},
		{"filename", toolimport.ErrFilename, http.StatusBadRequest, codeInvalidField, func(p problem) bool { return p.Field == "filename" }},
		{
			"selection", &toolimport.SelectionError{Field: "findings[1]", Reason: toolimport.ReasonNotImportable}, http.StatusBadRequest, codeInvalidField,
			func(p problem) bool { return p.Field == "findings[1]" && p.Reason == "not_importable" },
		},
		{
			"warnings", &findings.WarningsError{Warnings: []string{"asset.not_in_scope"}}, http.StatusConflict, codePreconditionsUnmet,
			func(p problem) bool { return len(p.Warnings) == 1 && p.Warnings[0] == "asset.not_in_scope" },
		},
		{
			"reason", &findings.FieldError{Field: "reason", Reason: "required"}, http.StatusBadRequest, codeInvalidField,
			func(p problem) bool { return p.Field == "reason" },
		},
		{"pending", toolimport.ErrTooMany, http.StatusConflict, codeTooManyRecords, nil},
		{"findings", findings.ErrTooMany, http.StatusConflict, codeTooManyRecords, nil},
		{"busy", toolimport.ErrBusy, http.StatusServiceUnavailable, codeImportBusy, nil},
		{"missing", toolimport.ErrNotFound, http.StatusNotFound, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newImportServer(t, &fakeImports{err: tc.err})
			req := importRequest(t, "?filename=a.xml", "application/octet-stream", strings.NewReader("<x/>"))
			if tc.name == "selection" || tc.name == "warnings" || tc.name == "reason" || tc.name == "findings" {
				req = importRequest(t, "/"+fileTestID.String()+"/apply", "application/json", strings.NewReader(`{"findings":[1]}`))
			}
			rec := serve(s, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			p := problemOf(t, rec)
			if p.Code != tc.code || (tc.check != nil && !tc.check(p)) {
				t.Errorf("problem = %+v", p)
			}
			if (tc.code == codeImportBusy) != (rec.Header().Get("Retry-After") != "") {
				t.Errorf("Retry-After = %q", rec.Header().Get("Retry-After"))
			}
		})
	}
}

func TestImportApplySelection(t *testing.T) {
	t.Parallel()

	im := &fakeImports{}
	s := newImportServer(t, im)
	body := `{"findings":[0,2],"hosts":[{"index":1,"in_scope":true},{"index":0,"in_scope":false}],` +
		`"acknowledge":["asset.not_in_scope"],"reason":"Agreed by phone."}`
	rec := serve(s, importRequest(t, "/"+fileTestID.String()+"/apply", "application/json", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	sel := im.sel
	if len(sel.Findings) != 2 || sel.Findings[1] != 2 || len(sel.Hosts) != 2 || !sel.Hosts[0].InScope || sel.Hosts[1].InScope ||
		sel.Hosts[1].Index != 0 || len(sel.Acknowledge) != 1 || sel.Reason != "Agreed by phone." {
		t.Errorf("selection = %+v", sel)
	}
	if !strings.Contains(rec.Body.String(), `"finding_ids":[]`) || !strings.Contains(rec.Body.String(), `"scope_items_added":2`) {
		t.Errorf("body = %s", rec.Body)
	}

	// Unknown members and wrong types are refused; indexes and warning
	// codes are the service's to check.
	for _, bad := range []string{`{"extra":1}`, `{"findings":["0"]}`, `{"hosts":[{"index":0}],"x":1}`} {
		rec := serve(s, importRequest(t, "/"+fileTestID.String()+"/apply", "application/json", strings.NewReader(bad)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", bad, rec.Code)
		}
	}
}
