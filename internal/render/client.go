package render

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Paths and headers of the renderer's HTTP API.
const (
	PathHealth  = "/healthz"
	PathVersion = "/v1/version"
	PathRender  = "/v1/render"
	// PathRenderDOCX renders a FormatDOCX bundle with Pandoc.
	PathRenderDOCX = "/v1/render/docx"
	// ParamCreationTimestamp is the query parameter of PathRender with the
	// document's creation time in Unix seconds: the same bundle and
	// timestamp give the same bytes.
	ParamCreationTimestamp = "creation_timestamp"
	// ContentTypeBundle is the media type of a bundle.
	ContentTypeBundle = "application/x-tar"
	// ContentTypePDF is the media type of a rendered PDF.
	ContentTypePDF = "application/pdf"
	// ContentTypeDOCX is the media type of a rendered DOCX.
	ContentTypeDOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	// HeaderRequestID carries the application's request or job ID into the
	// renderer's log.
	HeaderRequestID = "X-Request-ID"
)

// Version describes the renderer.
type Version struct {
	Renderer string `json:"renderer"`
	Typst    string `json:"typst"`
	// Pandoc is empty when the renderer has no Pandoc (no DOCX).
	Pandoc string `json:"pandoc,omitempty"`
}

// Path returns the renderer route of a format.
func (f Format) Path() string {
	if f == FormatDOCX {
		return PathRenderDOCX
	}
	return PathRender
}

// ContentType returns the media type of a document of a format.
func (f Format) ContentType() string {
	if f == FormatDOCX {
		return ContentTypeDOCX
	}
	return ContentTypePDF
}

// ClientOptions configure a Client.
type ClientOptions struct {
	// URL is the renderer's base URL, e.g. http://renderer:8090.
	URL string
	// Token authenticates the application to the renderer.
	Token string
	// Timeout bounds one request, transfer included; it must exceed the
	// renderer's own time limit.
	Timeout time.Duration
	// MaxBundleBytes is the renderer's bundle limit, checked before sending.
	MaxBundleBytes int64
	// MaxOutputBytes bounds the document the client accepts.
	MaxOutputBytes int64
	// Transport is the HTTP transport; nil uses a dedicated one without
	// proxies (the renderer is on an internal network).
	Transport http.RoundTripper
}

// Client talks to the renderer.
type Client struct {
	base *url.URL
	opts ClientOptions
	http *http.Client
}

// NewClient returns a client for o.URL.
func NewClient(o ClientOptions) (*Client, error) {
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("render: invalid renderer URL %q", o.URL)
	}
	t := o.Transport
	if t == nil {
		t = &http.Transport{Proxy: nil, MaxIdleConns: 2, IdleConnTimeout: time.Minute}
	}
	return &Client{
		base: u,
		opts: o,
		http: &http.Client{
			Transport: t,
			// The renderer never redirects; following one would send the
			// token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Result describes a rendered document.
type Result struct {
	Bytes  int64
	SHA256 [32]byte
}

// Params are the parameters of one render.
type Params struct {
	// CreatedAt is the document's creation time (whole seconds are used).
	CreatedAt time.Time
	// RequestID is passed to the renderer's log.
	RequestID string
	// MaxBytes, when positive, bounds this document below MaxOutputBytes:
	// a version's DOCX gets what its PDF left.
	MaxBytes int64
}

// Render sends the bundle and writes the document (PDF or DOCX, by the
// bundle's format) to dst. Errors are *Error; Temporary ones may be
// retried.
func (c *Client) Render(ctx context.Context, b Bundle, o Params, dst io.Writer) (Result, error) {
	if err := b.Validate(c.opts.MaxBundleBytes); err != nil {
		return Result{}, err
	}
	f := b.format()
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()

	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(b.WriteTar(pw)) }()
	defer func() { _ = pr.Close() }()

	q := url.Values{ParamCreationTimestamp: {strconv.FormatInt(max(o.CreatedAt.Unix(), 0), 10)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(f.Path())+"?"+q.Encode(), pr)
	if err != nil {
		return Result{}, unavailable(err)
	}
	req.Header.Set("Content-Type", ContentTypeBundle)
	if o.RequestID != "" {
		req.Header.Set(HeaderRequestID, o.RequestID)
	}
	resp, err := c.do(req)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Result{}, readError(resp)
	}
	if ct := resp.Header.Get("Content-Type"); ct != f.ContentType() {
		return Result{}, &Error{Code: CodeUnavailable, Detail: "unexpected content type " + strconv.Quote(ct)}
	}
	limit := c.opts.MaxOutputBytes
	if o.MaxBytes > 0 && o.MaxBytes < limit {
		limit = o.MaxBytes
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return Result{}, unavailable(err)
	case n > limit:
		return Result{}, &Error{Code: CodeOutputTooLarge, Detail: fmt.Sprintf("the document exceeds %d bytes", limit)}
	case n == 0:
		return Result{}, &Error{Code: CodeUnavailable, Detail: "empty document"}
	}
	var r Result
	r.Bytes = n
	copy(r.SHA256[:], h.Sum(nil))
	return r, nil
}

// Version asks the renderer for its versions; it also proves that the
// token is accepted.
func (c *Client) Version(ctx context.Context) (Version, error) {
	ctx, cancel := context.WithTimeout(ctx, min(c.opts.Timeout, 10*time.Second))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint(PathVersion), http.NoBody)
	if err != nil {
		return Version{}, unavailable(err)
	}
	resp, err := c.do(req)
	if err != nil {
		return Version{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Version{}, readError(resp)
	}
	var v Version
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&v); err != nil {
		return Version{}, &Error{Code: CodeUnavailable, Detail: "unreadable version response"}
	}
	return v, nil
}

func (c *Client) endpoint(p string) string {
	return strings.TrimSuffix(c.base.String(), "/") + p
}

func (c *Client) do(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+c.opts.Token)
	resp, err := c.http.Do(req)
	if err != nil {
		var e *Error
		if errors.As(err, &e) { // the bundle writer failed
			return nil, e
		}
		return nil, unavailable(err)
	}
	return resp, nil
}

// readError decodes an error response; anything else is unavailable.
func readError(resp *http.Response) error {
	var e Error
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e); err != nil || e.Code == "" {
		return &Error{Code: CodeUnavailable, Detail: fmt.Sprintf("renderer answered %d", resp.StatusCode)}
	}
	return &e
}

func unavailable(err error) error {
	return &Error{Code: CodeUnavailable, Detail: err.Error()}
}
