package server

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/remediation"
)

// TestRemediationErrors maps every service error to its status and code;
// an invalid field is "field"/"reason" internally and "fields" on the
// portal, whose problem schema has only that.
func TestRemediationErrors(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	invalid := &remediation.InputError{Field: "note", Reason: remediation.ReasonRequired}
	for _, c := range []struct {
		err    error
		portal bool
		status int
		code   string
	}{
		{invalid, false, http.StatusBadRequest, codeInvalidField},
		{invalid, true, http.StatusBadRequest, codeInvalidField},
		{remediation.ErrNotFound, true, http.StatusNotFound, ""},
		{remediation.ErrVersionMismatch, true, http.StatusPreconditionFailed, codeVersionMismatch},
		{remediation.ErrNotPublished, false, http.StatusConflict, codeFindingNotPublished},
		{remediation.ErrEngagementState, true, http.StatusConflict, codeEngagementState},
		{remediation.ErrTooManyEvents, false, http.StatusConflict, codeTooManyRecords},
		{errors.New("database gone"), false, http.StatusInternalServerError, ""},
	} {
		rec := httptest.NewRecorder()
		writeRemediationError(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), log, c.err, c.portal)
		var p problem
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if rec.Code != c.status || p.Code != c.code {
			t.Errorf("%v (portal %v) = %d %q, want %d %q", c.err, c.portal, rec.Code, p.Code, c.status, c.code)
		}
		if !errors.Is(c.err, invalid) {
			continue
		}
		if c.portal && (len(p.Fields) != 1 || p.Fields[0].Field != "note" || p.Field != "") ||
			!c.portal && (p.Field != "note" || p.Reason != remediation.ReasonRequired || len(p.Fields) != 0) {
			t.Errorf("invalid field (portal %v) = %+v", c.portal, p)
		}
	}
}
