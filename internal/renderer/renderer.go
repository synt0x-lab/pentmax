// Package renderer is the HTTP service of the renderer container.
// It accepts a bundle (internal/render) from pentmax, compiles
// it with a pinned Typst binary confined to the bundle's directory, and
// answers the PDF.
//
// The service has no database, no keys and no network route except the
// internal one to pentmax. Each request gets a fresh work directory that is
// removed afterwards; one render runs at a time.
package renderer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/render"
)

// Options configure the service.
type Options struct {
	// Token is the shared secret pentmax presents as a bearer token.
	Token config.Secret
	// Typst is the path of the Typst executable.
	Typst string
	// TypstVersion is reported by GET /v1/version (`typst --version`).
	TypstVersion string
	// Pandoc is the path of the Pandoc executable; empty means no DOCX
	// rendering (requests answer unsupported).
	Pandoc string
	// PandocVersion is reported by GET /v1/version (`pandoc --version`).
	PandocVersion string
	// PandocMaxHeap is Pandoc's heap limit (HeapPattern, e.g. "512m").
	PandocMaxHeap string
	// Version is the renderer's own version.
	Version string
	// WorkDir holds the per-request directories (a tmpfs in the container).
	WorkDir string
	// Timeout bounds one Typst run; the process is killed afterwards.
	Timeout time.Duration
	// MaxBundleBytes bounds the unpacked bundle.
	MaxBundleBytes int64
	// MaxOutputBytes bounds the PDF.
	MaxOutputBytes int64
	Log            *slog.Logger
}

// Service is the renderer's HTTP handler.
type Service struct {
	o     Options
	token [32]byte
	// slot admits one render at a time: Typst uses every CPU it gets, and
	// the work directory lives in a small tmpfs.
	slot chan struct{}
	mux  *http.ServeMux
}

// New returns the service.
func New(o Options) *Service {
	s := &Service{o: o, token: sha256.Sum256([]byte(o.Token.Reveal())), slot: make(chan struct{}, 1), mux: http.NewServeMux()}
	s.mux.HandleFunc("GET "+render.PathHealth, s.health)
	s.mux.HandleFunc("GET "+render.PathVersion, s.authorized(s.version))
	s.mux.HandleFunc("POST "+render.PathRender, s.authorized(s.handler(render.FormatPDF)))
	s.mux.HandleFunc("POST "+render.PathRenderDOCX, s.authorized(s.handler(render.FormatDOCX)))
	return s
}

// ServeHTTP implements http.Handler.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

func (s *Service) health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

// authorized requires the bearer token, compared in constant time over
// digests (equal length regardless of the input).
func (s *Service) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(got))
		if !ok || subtle.ConstantTimeCompare(sum[:], s.token[:]) != 1 {
			s.o.Log.WarnContext(r.Context(), "renderer request refused: bad token",
				slog.String("request_id", requestID(r)), slog.String("remote_addr", r.RemoteAddr))
			writeError(w, &render.Error{Code: render.CodeUnauthorized})
			return
		}
		next(w, r)
	}
}

func (s *Service) version(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(render.Version{Renderer: s.o.Version, Typst: s.o.TypstVersion, Pandoc: s.o.PandocVersion})
}

func (s *Service) handler(f render.Format) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.render(w, r, f) }
}

func (s *Service) render(w http.ResponseWriter, r *http.Request, format render.Format) {
	ctx := r.Context()
	log := s.o.Log.With(slog.String("request_id", requestID(r)), slog.String("format", string(format)))
	if format == render.FormatDOCX && s.o.Pandoc == "" {
		writeError(w, &render.Error{Code: render.CodeUnsupported, Detail: "this renderer has no Pandoc"})
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != render.ContentTypeBundle {
		writeError(w, &render.Error{Code: render.CodeBundleInvalid, Detail: "content type must be " + render.ContentTypeBundle})
		return
	}
	created, err := strconv.ParseInt(r.URL.Query().Get(render.ParamCreationTimestamp), 10, 64)
	if err != nil || created < 0 || created > time.Now().Add(24*time.Hour).Unix() {
		writeError(w, &render.Error{Code: render.CodeBundleInvalid, Detail: "invalid " + render.ParamCreationTimestamp})
		return
	}
	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	default:
		w.Header().Set("Retry-After", "5")
		writeError(w, &render.Error{Code: render.CodeBusy})
		return
	}

	job, err := os.MkdirTemp(s.o.WorkDir, "job-")
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = os.RemoveAll(job) }()

	start := time.Now()
	out, files, err := s.compile(ctx, job, http.MaxBytesReader(w, r.Body, s.o.MaxBundleBytes+(1<<20)), created, format)
	attrs := []any{slog.Int("files", files), slog.Duration("duration", time.Since(start))}
	if err != nil {
		// The code only: diagnostics can quote client data.
		log.InfoContext(ctx, "render failed", append(attrs, slog.String("code", render.CodeOf(err)))...)
		writeError(w, err)
		return
	}
	defer func() { _ = out.Close() }()
	st, err := out.Stat()
	if err != nil {
		writeError(w, err)
		return
	}
	log.InfoContext(ctx, "render done", append(attrs, slog.Int64("bytes", st.Size()))...)
	w.Header().Set("Content-Type", format.ContentType())
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	_, _ = io.Copy(w, out)
}

// compile unpacks the bundle into a fresh directory below job and runs
// Typst (PDF) or Pandoc (DOCX). The caller closes the returned file and
// removes job.
func (s *Service) compile(ctx context.Context, job string, body io.Reader, created int64, format render.Format) (*os.File, int, error) {
	dirs, err := makeDirs(job, format)
	if err != nil {
		return nil, 0, err
	}
	root, err := os.OpenRoot(dirs.src)
	if err != nil {
		return nil, 0, err
	}
	files, err := render.Extract(body, root, s.o.MaxBundleBytes, format)
	if err == nil && format == render.FormatDOCX {
		err = checkEntry(root)
	}
	_ = root.Close()
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			err = &render.Error{Code: render.CodeBundleTooLarge}
		}
		return nil, files, err
	}
	tool := "Typst"
	if format == render.FormatDOCX {
		tool = "Pandoc"
		err = s.pandoc(ctx, dirs)
	} else {
		err = s.typst(ctx, dirs, created)
	}
	if err != nil {
		return nil, files, err
	}
	f, err := os.Open(dirs.output)
	if err != nil {
		return nil, files, &render.Error{Code: render.CodeInternal, Detail: tool + " wrote no document"}
	}
	st, err := f.Stat()
	if err == nil && st.Size() > s.o.MaxOutputBytes {
		_ = f.Close()
		return nil, files, &render.Error{Code: render.CodeOutputTooLarge}
	}
	if err != nil || st.Size() == 0 {
		_ = f.Close()
		return nil, files, &render.Error{Code: render.CodeInternal, Detail: tool + " wrote an empty document"}
	}
	return f, files, nil
}

// checkEntry refuses a DOCX bundle whose document has raw nodes
// (checkDocument).
func checkEntry(root *os.Root) error {
	f, err := root.Open(render.EntryDOCX)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return checkDocument(f)
}

func requestID(r *http.Request) string {
	id := r.Header.Get(render.HeaderRequestID)
	if len(id) > 64 || strings.IndexFunc(id, func(c rune) bool { return c < 0x21 || c > 0x7e }) >= 0 {
		return ""
	}
	return id
}

// writeError answers a render.Error (anything else as internal, without
// details).
func writeError(w http.ResponseWriter, err error) {
	var e *render.Error
	if !errors.As(err, &e) {
		e = &render.Error{Code: render.CodeInternal}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(render.Status(e.Code))
	_ = json.NewEncoder(w).Encode(e)
}
