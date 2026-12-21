package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// fakeFiles records uploads and the owners asked for, and serves one
// configurable download.
type fakeFiles struct {
	maxBytes  int64
	uploads   int
	got       []byte
	uploadErr error
	file      attachments.File
	content   io.Reader
	owners    []attachments.Owner
}

func (f *fakeFiles) List(_ context.Context, _ policy.InternalScope, _ id.ID, o attachments.Owner) ([]attachments.File, error) {
	f.owners = append(f.owners, o)
	return []attachments.File{f.file}, nil
}

func (f *fakeFiles) Upload(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, o attachments.Owner, name string,
	size int64, body io.Reader,
) (attachments.File, error) {
	f.owners = append(f.owners, o)
	f.uploads++
	if f.uploadErr != nil {
		return attachments.File{}, f.uploadErr
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return attachments.File{}, err
	}
	if int64(len(b)) != size {
		return attachments.File{}, attachments.ErrIncomplete
	}
	f.got = b
	return attachments.File{ID: fileTestID, Filename: name, Size: size, SHA256: make([]byte, 32)}, nil
}

func (f *fakeFiles) Open(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, o attachments.Owner, _ id.ID) (*attachments.Download, error) {
	f.owners = append(f.owners, o)
	return attachments.NewDownload(f.file, f.content, io.NopCloser(nil)), nil
}

func (f *fakeFiles) Delete(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, o attachments.Owner, _ id.ID) error {
	f.owners = append(f.owners, o)
	return nil
}

func (f *fakeFiles) MaxBytes() int64 { return f.maxBytes }

var (
	fileTestID         = mustID("01900000-0000-7000-8000-0000000000f1")
	fileTestEngagement = mustID("01900000-0000-7000-8000-0000000000f2")
)

const fileTestToken = "FILETESTPENTESTERxxxxxxxxxxxxxxxxxxxxxxxxxx"

func newFileServer(t *testing.T, files *fakeFiles) *Server {
	t.Helper()
	sessions := matrixSessions{fileTestToken: {
		UserID: mustID("01900000-0000-7000-8000-0000000000f3"), Email: "p@example.test",
		Role: identity.RolePentester, State: identity.StateFull,
	}}
	return New(config.Default().Server, slog.New(slog.DiscardHandler), Options{Sessions: sessions, Files: files})
}

func uploadRequest(t *testing.T, body io.Reader, contentType, filename string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		"/api/internal/engagements/"+fileTestEngagement.String()+"/files?filename="+filename, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	withCookie(fileTestToken)(req)
	return req
}

func TestFileUploadProtocol(t *testing.T) {
	t.Parallel()

	big := bytes.Repeat([]byte("x"), 2<<20) // above server.max_body_bytes (1 MiB)
	tests := []struct {
		name        string
		body        []byte
		chunked     bool
		contentType string
		header      map[string]string
		max         int64
		uploadErr   error
		want        int
		wantCode    string
		reached     bool
	}{
		{name: "raw body above the JSON limit", body: big, contentType: "application/octet-stream", max: 4 << 20, want: 201, reached: true},
		{name: "empty file", body: []byte{}, contentType: "application/octet-stream", max: 4 << 20, want: 201, reached: true},
		{name: "too large by Content-Length", body: big, contentType: "application/octet-stream", max: 1 << 20, want: 413},
		{name: "no Content-Length", body: []byte("abc"), chunked: true, contentType: "application/octet-stream", max: 4 << 20, want: 411},
		{name: "JSON body", body: []byte(`{"a":1}`), contentType: "application/json", max: 4 << 20, want: 415},
		{name: "form", body: []byte("a=b"), contentType: "application/x-www-form-urlencoded", max: 4 << 20, want: 415},
		{name: "multipart form", body: []byte("--x--"), contentType: "multipart/form-data; boundary=x", max: 4 << 20, want: 415},
		{name: "text/plain", body: []byte("abc"), contentType: "text/plain", max: 4 << 20, want: 415},
		{name: "no content type", body: []byte("abc"), max: 4 << 20, want: 415},
		{
			name: "cross-site", body: []byte("abc"), contentType: "application/octet-stream", max: 4 << 20,
			header: map[string]string{"Sec-Fetch-Site": "cross-site"}, want: 403,
		},
		{
			name: "invalid name", body: []byte("abc"), contentType: "application/octet-stream", max: 4 << 20,
			uploadErr: &attachments.FieldError{Field: "filename", Reason: "invalid"}, want: 400, wantCode: codeInvalidField, reached: true,
		},
		{
			name: "incomplete", body: []byte("abc"), contentType: "application/octet-stream", max: 4 << 20,
			uploadErr: attachments.ErrIncomplete, want: 400, wantCode: codeIncompleteUpload, reached: true,
		},
		{
			name: "too many files", body: []byte("abc"), contentType: "application/octet-stream", max: 4 << 20,
			uploadErr: attachments.ErrTooMany, want: 409, wantCode: codeTooManyFiles, reached: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			files := &fakeFiles{maxBytes: tt.max, uploadErr: tt.uploadErr}
			s := newFileServer(t, files)
			var body io.Reader = bytes.NewReader(tt.body)
			if tt.chunked {
				body = io.MultiReader(body) // unknown length
			}
			req := uploadRequest(t, body, tt.contentType, "a.bin")
			if tt.chunked {
				req.ContentLength = -1
			}
			for k, v := range tt.header {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.want, rec.Body)
			}
			if (files.uploads > 0) != tt.reached {
				t.Errorf("reached the service: %v, want %v", files.uploads > 0, tt.reached)
			}
			if tt.wantCode != "" {
				var p problem
				_ = json.Unmarshal(rec.Body.Bytes(), &p)
				if p.Code != tt.wantCode {
					t.Errorf("code = %q, want %q", p.Code, tt.wantCode)
				}
			}
			if tt.want == 201 && !bytes.Equal(files.got, tt.body) {
				t.Errorf("service got %d bytes, want %d", len(files.got), len(tt.body))
			}
		})
	}
}

// TestRawBodyOnlyOnTheUploadRoute: other routes keep the JSON rule and the
// JSON body limit, even under the upload path with another method.
func TestRawBodyOnlyOnTheUploadRoute(t *testing.T) {
	t.Parallel()

	s := newFileServer(t, &fakeFiles{maxBytes: 4 << 20})
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/api/internal/engagements/" + fileTestEngagement.String() + "/files"},
		{http.MethodPost, "/api/internal/engagements/" + fileTestEngagement.String() + "/scope"},
		{http.MethodPost, "/api/internal/engagements/" + fileTestEngagement.String() + "/files/" + fileTestID.String()},
		{http.MethodPost, "/api/internal/engagements/" + fileTestEngagement.String() + "/authorizations"},
		{http.MethodPut, "/api/internal/engagements/" + fileTestEngagement.String() + "/authorizations/" + fileTestID.String()},
	} {
		req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, strings.NewReader("abc"))
		req.Header.Set("Content-Type", "application/octet-stream")
		withCookie(fileTestToken)(req)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s %s with a raw body = %d, want 415", tc.method, tc.path, rec.Code)
		}
	}
}

func TestFileDownloadHeaders(t *testing.T) {
	t.Parallel()

	tests := []struct {
		detected, want string
	}{
		{"image/png", "image/png"},
		{"application/pdf", "application/pdf"},
		{"text/plain; charset=utf-8", "text/plain; charset=utf-8"},
		{"text/html; charset=utf-8", "application/octet-stream"},
		{"text/xml; charset=utf-8", "application/octet-stream"},
		{"image/svg+xml", "application/octet-stream"},
		{"application/octet-stream", "application/octet-stream"},
	}
	for _, tt := range tests {
		files := &fakeFiles{
			file:    attachments.File{ID: fileTestID, Filename: `Bericht "Q3" — été.html`, ContentType: tt.detected, Size: 5},
			content: strings.NewReader("<b>x"),
		}
		files.file.Size = 4
		s := newFileServer(t, files)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			"/api/internal/engagements/"+fileTestEngagement.String()+"/files/"+fileTestID.String()+"/content", nil)
		withCookie(fileTestToken)(req)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		h := rec.Header()
		if rec.Code != http.StatusOK || rec.Body.String() != "<b>x" {
			t.Fatalf("%s: status %d, body %q", tt.detected, rec.Code, rec.Body)
		}
		if got := h.Get("Content-Type"); got != tt.want {
			t.Errorf("%s: Content-Type = %q, want %q", tt.detected, got, tt.want)
		}
		wantCD := `attachment; filename="Bericht _Q3_ _ _t_.html"; filename*=UTF-8''Bericht%20%22Q3%22%20%E2%80%94%20%C3%A9t%C3%A9.html`
		if got := h.Get("Content-Disposition"); got != wantCD {
			t.Errorf("Content-Disposition = %q, want %q", got, wantCD)
		}
		for k, v := range map[string]string{
			"Content-Security-Policy": downloadCSP, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
			"Content-Length": "4", "Cross-Origin-Resource-Policy": "same-origin",
		} {
			if got := h.Get(k); got != v {
				t.Errorf("%s = %q, want %q", k, got, v)
			}
		}
		if !strings.HasPrefix(h.Get("Content-Security-Policy"), "sandbox") {
			t.Error("download CSP is not sandboxed")
		}
	}
}

type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n > 0 {
		n := min(f.n, len(p))
		for i := range n {
			p[i] = 'x'
		}
		f.n -= n
		return n, nil
	}
	return 0, errors.New("storage: decryption failed")
}

// TestFileDownloadAbortsOnDamage: a read error after the headers went out
// must not look like a complete (short) file to the client.
func TestFileDownloadAbortsOnDamage(t *testing.T) {
	t.Parallel()

	files := &fakeFiles{
		file:    attachments.File{ID: fileTestID, Filename: "a.bin", ContentType: "application/octet-stream", Size: 100000},
		content: &failingReader{n: 70000},
	}
	srv := httptest.NewServer(newFileServer(t, files).Handler())
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		srv.URL+"/api/internal/engagements/"+fileTestEngagement.String()+"/files/"+fileTestID.String()+"/content", nil)
	if err != nil {
		t.Fatal(err)
	}
	withCookie(fileTestToken)(req)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err == nil {
		t.Fatalf("download of a damaged file completed with %d bytes", len(got))
	}
	if len(got) >= 100000 {
		t.Errorf("received %d bytes", len(got))
	}
}

// TestFileRoutesPassTheirOwner: general file routes reach the engagement's
// files, document routes the documents of the authorization in their path,
// never the other way round.
func TestFileRoutesPassTheirOwner(t *testing.T) {
	t.Parallel()

	auth := mustID("01900000-0000-7000-8000-0000000000f4")
	base := "/api/internal/engagements/" + fileTestEngagement.String()
	docs := base + "/authorizations/" + auth.String() + "/documents"
	tests := []struct {
		method, path, contentType string
		body                      string
		want                      attachments.Owner
	}{
		{http.MethodPost, base + "/files?filename=a.txt", "application/octet-stream", "abc", attachments.EngagementFiles()},
		{http.MethodGet, base + "/files", "", "", attachments.EngagementFiles()},
		{http.MethodGet, base + "/files/" + fileTestID.String() + "/content", "", "", attachments.EngagementFiles()},
		{http.MethodDelete, base + "/files/" + fileTestID.String(), "", "", attachments.EngagementFiles()},
		{http.MethodPost, docs + "?filename=a.txt", "application/octet-stream", "abc", attachments.AuthorizationDocuments(auth)},
		{http.MethodGet, docs + "/" + fileTestID.String() + "/content", "", "", attachments.AuthorizationDocuments(auth)},
		{http.MethodDelete, docs + "/" + fileTestID.String(), "", "", attachments.AuthorizationDocuments(auth)},
	}
	for _, tt := range tests {
		files := &fakeFiles{
			maxBytes: 1 << 20, file: attachments.File{ID: fileTestID, Filename: "a.txt", Size: 1}, content: strings.NewReader("x"),
		}
		s := newFileServer(t, files)
		req := httptest.NewRequestWithContext(t.Context(), tt.method, tt.path, strings.NewReader(tt.body))
		if tt.contentType != "" {
			req.Header.Set("Content-Type", tt.contentType)
		}
		withCookie(fileTestToken)(req)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code >= 300 {
			t.Errorf("%s %s = %d: %s", tt.method, tt.path, rec.Code, rec.Body)
			continue
		}
		if len(files.owners) != 1 || files.owners[0] != tt.want {
			t.Errorf("%s %s reached owners %+v, want %+v", tt.method, tt.path, files.owners, tt.want)
		}
	}
}

func TestContentDispositionNeverBreaksTheHeader(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"a\";b.txt", `a\b`, "100%.txt", "ünïcödé.pdf", "a;filename=evil.exe", "x\u00a0y"} {
		cd := contentDisposition(name)
		ascii, _, _ := strings.Cut(strings.TrimPrefix(cd, `attachment; filename="`), `"; filename*=`)
		if strings.ContainsAny(ascii, "\"\\%\r\n") {
			t.Errorf("%q: fallback name %q contains a special character", name, ascii)
		}
		_, ext, _ := strings.Cut(cd, "filename*=UTF-8''")
		if strings.ContainsAny(ext, " \";\\") {
			t.Errorf("%q: encoded name %q is not a token", name, ext)
		}
	}
}

// TestFileCanceledIsNoServerError: a request whose context ended is
// answered 503, not logged as a failed file operation.
func TestFileCanceledIsNoServerError(t *testing.T) {
	t.Parallel()
	for _, err := range []error{context.Canceled, context.DeadlineExceeded} {
		files := &fakeFiles{maxBytes: 1 << 20, uploadErr: err}
		rec := httptest.NewRecorder()
		newFileServer(t, files).Handler().ServeHTTP(rec, uploadRequest(t, strings.NewReader("abc"), "application/octet-stream", "a.txt"))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%v: %d %s", err, rec.Code, rec.Body)
		}
	}
}
