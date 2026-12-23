package server

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/synt0x-lab/pentmax/internal/clientip"
	"github.com/synt0x-lab/pentmax/internal/logging"
)

// headerRequestID carries the server-generated request ID in responses.
const headerRequestID = "X-Request-ID"

// maxLoggedLen truncates free-text request fields in access logs.
const maxLoggedLen = 256

// securityHeaders are set on every response before any handler runs, so
// they are present on errors, 404s and recovered panics as well.
//
// The CSP is the strict API policy: API responses never need to load or
// execute anything. The SPA HTML shells override it with SPACSP (spa.go).
var securityHeaders = map[string]string{
	"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
	"Strict-Transport-Security":    "max-age=63072000; includeSubDomains",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
	"Referrer-Policy":              "no-referrer",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	// The shells load only same-origin resources (SPACSP), which all carry
	// CORP same-origin; COEP makes that a browser rule.
	"Cross-Origin-Embedder-Policy": "require-corp",
	// No browsing-topics: Chromium removed the Topics API and warns about
	// the unknown feature; the CSP admits no third-party script
	// that could ask for topics anyway.
	"Permissions-Policy": "accelerometer=(), camera=(), display-capture=(), " +
		"geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=()",
	// Responses contain confidential client data; never cache by default.
	// Static assets opt in to caching explicitly (spa.go).
	"Cache-Control": "no-store",
}

// middleware wraps an http.Handler.
type middleware func(http.Handler) http.Handler

// chain applies middlewares so that the first one is the outermost.
func chain(h http.Handler, mws ...middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// withRequestID assigns a fresh random request ID to every request. Inbound
// X-Request-ID headers are ignored: they are attacker-controlled and would
// allow log forging and correlation confusion.
func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := rand.Text() // 128 bits, base32
		w.Header().Set(headerRequestID, id)
		next.ServeHTTP(w, r.WithContext(logging.WithRequestID(r.Context(), id)))
	})
}

// withSecurityHeaders sets the security headers on every response.
func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		for k, v := range securityHeaders {
			h.Set(k, v)
		}
		next.ServeHTTP(w, r)
	})
}

// withMaxBody caps request bodies. File uploads are capped by their handler
// with uploads.max_bytes instead, and the routes that take the files of a
// Vulnatrix release have a fixed limit of their own.
func withMaxBody(limit int64) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case isRawUpload(r):
			case isVulnatrixUpload(r):
				r.Body = http.MaxBytesReader(w, r.Body, max(limit, maxVulnatrixBody))
			default:
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// withAccessLog logs one record per request. It logs the matched route
// pattern and the path without the query string: query strings may carry
// tokens and must never reach logs. Health checks are logged at debug level.
func withAccessLog(log *slog.Logger) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &responseRecorder{ResponseWriter: w}
			slot := &routeSlot{}
			r = r.WithContext(context.WithValue(r.Context(), routeKey{}, slot))
			next.ServeHTTP(rec, r)

			level := slog.LevelInfo
			if slot.pattern == patternHealthz || slot.pattern == patternReadyz {
				level = slog.LevelDebug
			}
			log.LogAttrs(r.Context(), level, "http request",
				slog.String("method", r.Method),
				slog.String("route", slot.pattern),
				slog.String("path", truncate(r.URL.Path)),
				slog.Int("status", rec.status()),
				slog.Int64("bytes", rec.bytes),
				slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000),
				slog.String("remote_addr", r.RemoteAddr),
				slog.String("client_ip", clientIPString(r)),
				slog.String("user_agent", truncate(r.UserAgent())),
			)
		})
	}
}

// routeSlot carries the matched route pattern back to the access log.
// ServeMux sets Request.Pattern on the request it dispatches, which is a
// copy whenever a middleware in between derived a new request (WithContext),
// so the access log cannot read the pattern from its own request.
type routeSlot struct{ pattern string }

type routeKey struct{}

// recordRoute stores the pattern of a dispatched request for the access log.
func recordRoute(r *http.Request) {
	if s, ok := r.Context().Value(routeKey{}).(*routeSlot); ok {
		s.pattern = r.Pattern
	}
}

// withRecover turns panics into 500 responses and logs them with a stack
// trace. http.ErrAbortHandler is re-panicked as net/http expects.
func withRecover(log *slog.Logger) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := &responseRecorder{ResponseWriter: w}
			defer func() {
				v := recover()
				if v == nil {
					return
				}
				if v == http.ErrAbortHandler { //nolint:errorlint // sentinel compared by identity, as net/http does.
					panic(v)
				}
				log.ErrorContext(r.Context(), "panic while handling request",
					slog.String("panic", fmt.Sprint(v)),
					slog.String("stack", string(debug.Stack())),
				)
				if !rec.wroteHeader {
					writeProblem(rec, r, http.StatusInternalServerError, "")
				}
			}()
			next.ServeHTTP(rec, r)
		})
	}
}

// responseRecorder records the status code and body size.
type responseRecorder struct {
	http.ResponseWriter
	code        int
	bytes       int64
	wroteHeader bool
}

func (rr *responseRecorder) WriteHeader(code int) {
	if !rr.wroteHeader {
		rr.code = code
		rr.wroteHeader = true
	}
	rr.ResponseWriter.WriteHeader(code)
}

func (rr *responseRecorder) Write(b []byte) (int, error) {
	if !rr.wroteHeader {
		rr.WriteHeader(http.StatusOK)
	}
	n, err := rr.ResponseWriter.Write(b)
	rr.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (rr *responseRecorder) Unwrap() http.ResponseWriter {
	return rr.ResponseWriter
}

func (rr *responseRecorder) status() int {
	if !rr.wroteHeader {
		return http.StatusOK
	}
	return rr.code
}

func clientIPString(r *http.Request) string {
	if a := clientip.FromContext(r.Context()); a.IsValid() {
		return a.String()
	}
	return ""
}

func truncate(s string) string {
	if len(s) <= maxLoggedLen {
		return s
	}
	return s[:maxLoggedLen] + "…"
}
