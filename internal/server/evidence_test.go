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

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// fakeEvidence serves one piece of evidence and fails with err.
type fakeEvidence struct {
	noEvidence
	err         error
	previewType string
	uploads     int
	got         []byte
	gotOrder    []id.ID
	gotVersion  uint32
	gotPreview  []bool
}

func (f *fakeEvidence) UploadEvidence(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, name string,
	size int64, body io.Reader,
) (attachments.Evidence, error) {
	f.uploads++
	b, err := io.ReadAll(body)
	if err != nil {
		return attachments.Evidence{}, err
	}
	f.got = b
	if f.err != nil {
		return attachments.Evidence{}, f.err
	}
	return attachments.Evidence{ID: fileTestID, Number: 3, Filename: name, Size: size, Preview: "available", Width: 4, Height: 2, Version: 1, UploadedBy: fileTestID}, nil
}

func (f *fakeEvidence) OpenEvidence(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _, vid id.ID, preview bool) (*attachments.Download, error) {
	f.gotPreview = append(f.gotPreview, preview)
	if f.err != nil {
		return nil, f.err
	}
	ct := "text/html; charset=utf-8"
	if preview {
		ct = f.previewType
	}
	return attachments.NewDownload(attachments.File{ID: vid, Filename: "shot<1>.html", ContentType: ct, Size: 4},
		strings.NewReader("\x89PNG"), io.NopCloser(nil)), nil
}

func (f *fakeEvidence) UpdateEvidence(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _, vid id.ID, version uint32,
	caption string,
) (attachments.Evidence, error) {
	f.gotVersion = version
	return attachments.Evidence{ID: vid, Number: 1, Caption: caption, Preview: "not_image", Version: version + 1, UploadedBy: fileTestID}, f.err
}

func (f *fakeEvidence) ReorderEvidence(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, order []id.ID) ([]attachments.Evidence, error) {
	f.gotOrder = order
	return nil, f.err
}

func (f *fakeEvidence) DeleteEvidence(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _, _ id.ID, version uint32) error {
	f.gotVersion = version
	return f.err
}

func newEvidenceServer(t *testing.T, ev *fakeEvidence) *Server {
	t.Helper()
	sessions := matrixSessions{fileTestToken: {
		UserID: mustID("01900000-0000-7000-8000-0000000000f3"), Email: "p@example.test",
		Role: identity.RolePentester, State: identity.StateFull,
	}}
	return New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: sessions, Files: &fakeFiles{maxBytes: 4 << 20}, Evidence: ev,
	})
}

const evidenceBase = "/api/internal/engagements/01900000-0000-7000-8000-0000000000f2/findings/01900000-0000-7000-8000-0000000000f4/evidence"

func evidenceRequest(t *testing.T, method, path, contentType string, body io.Reader) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, evidenceBase+path, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	withCookie(fileTestToken)(req)
	return req
}

func serve(s *Server, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func problemOf(t *testing.T, rec *httptest.ResponseRecorder) problem {
	t.Helper()
	var p problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("not a problem: %s", rec.Body)
	}
	return p
}

func TestEvidenceUploadIsARawUpload(t *testing.T) {
	t.Parallel()

	ev := &fakeEvidence{}
	s := newEvidenceServer(t, ev)
	big := bytes.Repeat([]byte("x"), 2<<20) // above the JSON body limit
	rec := serve(s, evidenceRequest(t, http.MethodPost, "?filename=shot.png", "application/octet-stream", bytes.NewReader(big)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if !bytes.Equal(ev.got, big) {
		t.Errorf("service got %d bytes, want %d", len(ev.got), len(big))
	}
	if rec.Header().Get("ETag") != `"1"` {
		t.Errorf("ETag = %q", rec.Header().Get("ETag"))
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["number"] != float64(3) || out["preview"] != "available" || out["width"] != float64(4) {
		t.Errorf("body = %v (%s)", out, rec.Body)
	}

	// JSON, forms and multipart stay refused on the upload route.
	for _, ct := range []string{"application/json", "multipart/form-data; boundary=x", "text/plain"} {
		if rec := serve(s, evidenceRequest(t, http.MethodPost, "?filename=a", ct, strings.NewReader("{}"))); rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s: status = %d, want 415", ct, rec.Code)
		}
	}
	// The other evidence routes keep the JSON rule.
	if rec := serve(s, evidenceRequest(t, http.MethodPut, "/order", "application/octet-stream", strings.NewReader("x"))); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("order with a raw body: status = %d, want 415", rec.Code)
	}
}

func TestEvidenceUploadErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		err      error
		status   int
		code     string
		retry    bool
		quotaSet bool
	}{
		{"quota", &attachments.QuotaError{Used: 10, Needed: 5, Quota: 12}, http.StatusConflict, codeQuotaExceeded, false, true},
		{"busy", attachments.ErrBusy, http.StatusServiceUnavailable, codeImageBusy, true, false},
		{"too many", attachments.ErrTooMany, http.StatusConflict, codeTooManyFiles, false, false},
		{"name", &attachments.FieldError{Field: "filename", Reason: "invalid"}, http.StatusBadRequest, codeInvalidField, false, false},
		{"missing finding", attachments.ErrNotFound, http.StatusNotFound, "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newEvidenceServer(t, &fakeEvidence{err: tc.err})
			rec := serve(s, evidenceRequest(t, http.MethodPost, "?filename=a.png", "application/octet-stream", strings.NewReader("abc")))
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			p := problemOf(t, rec)
			if p.Code != tc.code {
				t.Errorf("code = %q, want %q", p.Code, tc.code)
			}
			if tc.retry != (rec.Header().Get("Retry-After") != "") {
				t.Errorf("Retry-After = %q", rec.Header().Get("Retry-After"))
			}
			if tc.quotaSet && (p.UsedBytes == nil || *p.UsedBytes != 10 || *p.NeededBytes != 5 || *p.QuotaBytes != 12) {
				t.Errorf("quota members = %v %v %v", p.UsedBytes, p.NeededBytes, p.QuotaBytes)
			}
		})
	}
}

func TestEvidencePreviewHeaders(t *testing.T) {
	t.Parallel()

	ev := &fakeEvidence{previewType: "image/png"}
	s := newEvidenceServer(t, ev)
	rec := serve(s, evidenceRequest(t, http.MethodGet, "/"+fileTestID.String()+"/preview", "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	h := rec.Header()
	for k, want := range map[string]string{
		"Content-Type":                 "image/png",
		"Content-Disposition":          "inline",
		"X-Content-Type-Options":       "nosniff",
		"Content-Security-Policy":      previewCSP,
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":                "no-store",
	} {
		if got := h.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if len(ev.gotPreview) != 1 || !ev.gotPreview[0] {
		t.Errorf("service asked for preview = %v", ev.gotPreview)
	}
}

// A preview is served only as pentmax's own encodings; anything else (a
// bug or a tampered row) is never sent inline.
func TestEvidencePreviewRefusesOtherTypes(t *testing.T) {
	t.Parallel()

	for _, ct := range []string{"text/html; charset=utf-8", "image/svg+xml", "image/gif", ""} {
		s := newEvidenceServer(t, &fakeEvidence{previewType: ct})
		rec := serve(s, evidenceRequest(t, http.MethodGet, "/"+fileTestID.String()+"/preview", "", nil))
		if rec.Code != http.StatusInternalServerError || problemOf(t, rec).Code != codeFileUnavailable {
			t.Errorf("%q: status = %d: %s", ct, rec.Code, rec.Body)
		}
	}
}

func TestEvidenceDownloadIsAnAttachment(t *testing.T) {
	t.Parallel()

	ev := &fakeEvidence{previewType: "image/png"}
	s := newEvidenceServer(t, ev)
	rec := serve(s, evidenceRequest(t, http.MethodGet, "/"+fileTestID.String()+"/content", "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	h := rec.Header()
	if !strings.HasPrefix(h.Get("Content-Disposition"), "attachment;") {
		t.Errorf("Content-Disposition = %q", h.Get("Content-Disposition"))
	}
	// Detected HTML is never sent as such.
	if h.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("Content-Type = %q", h.Get("Content-Type"))
	}
	if h.Get("Content-Security-Policy") != downloadCSP {
		t.Errorf("CSP = %q", h.Get("Content-Security-Policy"))
	}
	if len(ev.gotPreview) != 1 || ev.gotPreview[0] {
		t.Errorf("service asked for preview = %v", ev.gotPreview)
	}
}

func TestEvidenceChangesNeedIfMatch(t *testing.T) {
	t.Parallel()

	s := newEvidenceServer(t, &fakeEvidence{})
	path := "/" + fileTestID.String()
	if rec := serve(s, evidenceRequest(t, http.MethodPut, path, "application/json", strings.NewReader(`{"caption":"x"}`))); rec.Code != http.StatusPreconditionRequired {
		t.Errorf("PUT without If-Match = %d, want 428", rec.Code)
	}
	if rec := serve(s, evidenceRequest(t, http.MethodDelete, path, "", nil)); rec.Code != http.StatusPreconditionRequired {
		t.Errorf("DELETE without If-Match = %d, want 428", rec.Code)
	}

	ev := &fakeEvidence{}
	s = newEvidenceServer(t, ev)
	req := evidenceRequest(t, http.MethodPut, path, "application/json", strings.NewReader(`{"caption":"Admin login"}`))
	req.Header.Set("If-Match", `"7"`)
	rec := serve(s, req)
	if rec.Code != http.StatusOK || ev.gotVersion != 7 || rec.Header().Get("ETag") != `"8"` {
		t.Errorf("PUT = %d, version %d, ETag %q", rec.Code, ev.gotVersion, rec.Header().Get("ETag"))
	}
	// Unknown members are refused (no mass assignment).
	req = evidenceRequest(t, http.MethodPut, path, "application/json", strings.NewReader(`{"caption":"x","number":9}`))
	req.Header.Set("If-Match", `"7"`)
	if rec := serve(s, req); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown member = %d, want 400", rec.Code)
	}
}

func TestEvidenceDeleteErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{attachments.ErrEvidenceReferenced, http.StatusConflict, codeEvidenceReferenced},
		{attachments.ErrVersionMismatch, http.StatusPreconditionFailed, codeVersionMismatch},
		{nil, http.StatusNoContent, ""},
	} {
		s := newEvidenceServer(t, &fakeEvidence{err: tc.err})
		req := evidenceRequest(t, http.MethodDelete, "/"+fileTestID.String(), "", nil)
		req.Header.Set("If-Match", `"1"`)
		rec := serve(s, req)
		if rec.Code != tc.status {
			t.Errorf("%v: status = %d, want %d", tc.err, rec.Code, tc.status)
			continue
		}
		if tc.code != "" && problemOf(t, rec).Code != tc.code {
			t.Errorf("%v: code = %q", tc.err, problemOf(t, rec).Code)
		}
	}
}

func TestEvidenceReorder(t *testing.T) {
	t.Parallel()

	ev := &fakeEvidence{}
	s := newEvidenceServer(t, ev)
	body := `{"order":["` + fileTestID.String() + `","` + fileTestEngagement.String() + `"]}`
	rec := serve(s, evidenceRequest(t, http.MethodPut, "/order", "application/json", strings.NewReader(body)))
	if rec.Code != http.StatusOK || len(ev.gotOrder) != 2 || ev.gotOrder[0] != fileTestID {
		t.Fatalf("status = %d, order %v: %s", rec.Code, ev.gotOrder, rec.Body)
	}

	ev = &fakeEvidence{err: &attachments.FieldError{Field: "order", Reason: attachments.ReasonMismatch}}
	s = newEvidenceServer(t, ev)
	rec = serve(s, evidenceRequest(t, http.MethodPut, "/order", "application/json", strings.NewReader(`{"order":[]}`)))
	if p := problemOf(t, rec); rec.Code != http.StatusBadRequest || p.Field != "order" || p.Reason != attachments.ReasonMismatch {
		t.Errorf("mismatch = %d %+v", rec.Code, p)
	}

	// More IDs than evidence can exist are refused before the service.
	ids := make([]string, attachments.MaxEvidence+1)
	for i := range ids {
		ids[i] = `"` + fileTestID.String() + `"`
	}
	ev = &fakeEvidence{}
	s = newEvidenceServer(t, ev)
	rec = serve(s, evidenceRequest(t, http.MethodPut, "/order", "application/json", strings.NewReader(`{"order":[`+strings.Join(ids, ",")+`]}`)))
	if rec.Code != http.StatusBadRequest || ev.gotOrder != nil {
		t.Errorf("oversized order = %d, reached service %v", rec.Code, ev.gotOrder != nil)
	}
}
