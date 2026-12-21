package render

import (
	"errors"
	"net/http"
)

// Error codes of the renderer. Every failed request answers JSON
// {"code", "detail", "diagnostics"}; the code decides what the
// application does with it.
const (
	// CodeUnauthorized: missing or wrong token.
	CodeUnauthorized = "unauthorized"
	// CodeBusy: the renderer is rendering another bundle; try again.
	CodeBusy = "busy"
	// CodeBundleInvalid: the archive is not an acceptable bundle.
	CodeBundleInvalid = "bundle_invalid"
	// CodeBundleTooLarge: the bundle exceeds the renderer's size limit.
	CodeBundleTooLarge = "bundle_too_large"
	// CodeCompileError: Typst reported errors (diagnostics attached).
	CodeCompileError = "compile_error"
	// CodeTimeout: the render exceeded the time limit and was killed.
	CodeTimeout = "timeout"
	// CodeKilled: Typst was killed by a signal, usually the container's
	// memory limit.
	CodeKilled = "killed"
	// CodeOutputTooLarge: the document exceeds the output limit.
	CodeOutputTooLarge = "output_too_large"
	// CodeUnsupported: the renderer cannot render this format (a DOCX
	// bundle to a renderer without Pandoc).
	CodeUnsupported = "unsupported"
	// CodeInternal: a failure of the renderer itself.
	CodeInternal = "internal"
	// CodeUnavailable is never sent by the renderer: the client reports it
	// when the renderer cannot be reached or answers unexpectedly.
	CodeUnavailable = "unavailable"
)

// statusOf maps codes to HTTP statuses.
var statusOf = map[string]int{
	CodeUnauthorized:   http.StatusUnauthorized,
	CodeBusy:           http.StatusServiceUnavailable,
	CodeBundleInvalid:  http.StatusBadRequest,
	CodeBundleTooLarge: http.StatusRequestEntityTooLarge,
	CodeCompileError:   http.StatusUnprocessableEntity,
	CodeTimeout:        http.StatusUnprocessableEntity,
	CodeKilled:         http.StatusUnprocessableEntity,
	CodeOutputTooLarge: http.StatusUnprocessableEntity,
	CodeUnsupported:    http.StatusUnprocessableEntity,
	CodeInternal:       http.StatusInternalServerError,
}

// Status returns the HTTP status of a code.
func Status(code string) int {
	if s, ok := statusOf[code]; ok {
		return s
	}
	return http.StatusInternalServerError
}

// Error is a failed render or a failed request to the renderer.
type Error struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
	// Diagnostics are Typst's (or Pandoc's) messages for CodeCompileError, with paths
	// relative to the bundle. They can quote bundle content, so they are
	// shown to whoever may see the bundle and never logged.
	Diagnostics string `json:"diagnostics,omitempty"`
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return "render: " + e.Code + ": " + e.Detail
	}
	return "render: " + e.Code
}

// Temporary reports whether retrying the same bundle later can succeed:
// the renderer was busy, unreachable or failed internally. Everything else
// is a property of the bundle (or the configuration) and fails again.
func (e *Error) Temporary() bool {
	switch e.Code {
	case CodeBusy, CodeUnavailable, CodeInternal:
		return true
	}
	return false
}

// CodeOf returns the code of a render error, or CodeInternal.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeInternal
}
