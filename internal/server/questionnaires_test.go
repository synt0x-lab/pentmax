package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// fakeQuestionnaires answers every change with the error chosen by the
// test and records what it was given.
type fakeQuestionnaires struct {
	noQuestionnaires
	err     error
	schema  string
	version uint32
	items   []scope.Input
}

func (f *fakeQuestionnaires) CreateTemplate(_ context.Context, _ audit.Actor, schema []byte) (questionnaire.TemplateDoc, error) {
	f.schema = string(schema)
	return questionnaire.TemplateDoc{TemplateSummary: questionnaire.TemplateSummary{ID: scopedItem, Version: 1}, Schema: f.schema}, f.err
}

func (f *fakeQuestionnaires) Send(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (questionnaire.Questionnaire, error) {
	return scopedQuestionnaire(scopedItem), f.err
}

func (f *fakeQuestionnaires) Delete(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32) error {
	f.version = v
	return f.err
}

func (f *fakeQuestionnaires) Return(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32, _ string) (questionnaire.Questionnaire, error) {
	f.version = v
	return scopedQuestionnaire(scopedItem), f.err
}

func (f *fakeQuestionnaires) Convert(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32, items []scope.Input) (questionnaire.ConvertResult, error) {
	f.version, f.items = v, items
	return questionnaire.ConvertResult{Added: len(items), InScope: len(items), Version: v + 1}, f.err
}

func newQuestionnaireEnv(t *testing.T) (*authEnv, *fakeQuestionnaires) {
	t.Helper()
	fake := newFakeAuth()
	fq := &fakeQuestionnaires{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Questionnaires: fq, SPA: testSPA(),
	})
	return &authEnv{h: s.Handler(), fake: fake, srv: s}, fq
}

var questionnaireBase = "/api/internal/engagements/" + scopedOwn.String() + "/questionnaires"

func TestQuestionnaireErrorMapping(t *testing.T) {
	t.Parallel()
	one := questionnaireBase + "/" + scopedItem.String()
	cases := []struct {
		name, method, path, body string
		err                      error
		status                   int
		code, field, reason      string
	}{
		{
			"invalid template", http.MethodPost, "/api/internal/questionnaire-templates", `{"schema":"{}"}`,
			&questionnaire.TemplateError{Path: "/properties/a", Reason: "unknown_keyword"},
			http.StatusBadRequest, codeInvalidTemplate, "/properties/a", "unknown_keyword",
		},
		{
			"duplicate title", http.MethodPost, "/api/internal/questionnaire-templates", `{"schema":"{}"}`,
			questionnaire.ErrDuplicateTitle, http.StatusConflict, codeDuplicateTitle, "title", "",
		},
		{
			"too many templates", http.MethodPost, "/api/internal/questionnaire-templates", `{"schema":"{}"}`,
			questionnaire.ErrTooManyTemplates, http.StatusConflict, codeTooManyTemplates, "", "",
		},
		{
			"engagement state", http.MethodPost, questionnaireBase, `{"template_id":"` + scopedItem.String() + `"}`,
			questionnaire.ErrEngagementState, http.StatusConflict, codeEngagementState, "", "",
		},
		{
			"unknown template", http.MethodPost, questionnaireBase, `{"template_id":"` + scopedItem.String() + `"}`,
			&questionnaire.InputError{Field: "template_id", Reason: "not_found"},
			http.StatusBadRequest, codeInvalidField, "template_id", "not_found",
		},
		{
			"too many questionnaires", http.MethodPost, questionnaireBase, `{"template_id":"` + scopedItem.String() + `"}`,
			questionnaire.ErrTooManyQuestionnaires, http.StatusConflict, codeTooManyQuestionnaires, "", "",
		},
		{
			"submitted", http.MethodDelete, one, "", questionnaire.ErrSubmitted,
			http.StatusConflict, codeQuestionnaireSubmitted, "", "",
		},
		{
			"stale", http.MethodDelete, one, "", questionnaire.ErrVersionMismatch,
			http.StatusPreconditionFailed, codeVersionMismatch, "", "",
		},
		{
			"not submitted", http.MethodPost, one + "/return", `{"reason":"More"}`, questionnaire.ErrNotSubmitted,
			http.StatusConflict, codeQuestionnaireNotSubmitted, "", "",
		},
		{
			"not found", http.MethodPost, one + "/return", `{"reason":"More"}`, questionnaire.ErrNotFound,
			http.StatusNotFound, "", "", "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, fq := newQuestionnaireEnv(t)
			fq.err = c.err
			rec := e.do(t, c.method, c.path, c.body, withCookie(tokenAdmin), withHeader("If-Match", `"4"`))
			if rec.Code != c.status {
				t.Fatalf("status = %d %s, want %d", rec.Code, rec.Body, c.status)
			}
			var p struct{ Code, Field, Reason string }
			if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
			if p.Code != c.code || p.Field != c.field || p.Reason != c.reason {
				t.Errorf("problem = %+v, want %s/%s/%s", p, c.code, c.field, c.reason)
			}
		})
	}
}

func TestQuestionnaireChangesRequireIfMatch(t *testing.T) {
	t.Parallel()
	e, fq := newQuestionnaireEnv(t)
	one := questionnaireBase + "/" + scopedItem.String()
	tpl := "/api/internal/questionnaire-templates/" + scopedItem.String()
	for _, r := range []struct{ method, path, body string }{
		{http.MethodPut, tpl, `{"schema":"{}"}`},
		{http.MethodDelete, tpl, ""},
		{http.MethodDelete, one, ""},
		{http.MethodPost, one + "/return", `{"reason":"More"}`},
		{http.MethodPost, one + "/convert", `{"items":[{"type":"ip","value":"10.0.0.9","in_scope":true}]}`},
	} {
		rec := e.do(t, r.method, r.path, r.body, withCookie(tokenAdmin))
		if rec.Code != http.StatusPreconditionRequired {
			t.Errorf("%s %s without If-Match = %d", r.method, r.path, rec.Code)
		}
	}

	// Convert passes the items and the version through and returns the new ETag.
	rec := e.do(t, http.MethodPost, one+"/convert", `{"items":[{"type":"ip","value":"10.0.0.9","in_scope":true,"notes":"n"}]}`,
		withCookie(tokenAdmin), withHeader("If-Match", `"3"`))
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"4"` || fq.version != 3 ||
		len(fq.items) != 1 || fq.items[0] != (scope.Input{Type: "ip", Value: "10.0.0.9", InScope: true, Notes: "n"}) {
		t.Errorf("convert = %d %q %s, version %d, items %+v", rec.Code, rec.Header().Get("ETag"), rec.Body, fq.version, fq.items)
	}

	// Refused rows are reported by their position among the items.
	fq.err = &scope.ImportError{Rows: []scope.RowError{{Row: 1, Field: "value", Reason: "duplicate"}}}
	rec = e.do(t, http.MethodPost, one+"/convert", `{"items":[{"type":"ip","value":"10.0.0.9","in_scope":true}]}`,
		withCookie(tokenAdmin), withHeader("If-Match", `"3"`))
	var p struct {
		Code string
		Rows []struct {
			Row           int
			Field, Reason string
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusBadRequest || p.Code != codeInvalidRows || len(p.Rows) != 1 || p.Rows[0].Row != 1 || p.Rows[0].Reason != "duplicate" {
		t.Errorf("refused rows = %d %s", rec.Code, rec.Body)
	}

	// The template is passed on as the text it was sent as.
	fq.err = nil
	const schema = "{\n  \"title\": \"T\"\n}"
	body, _ := json.Marshal(map[string]string{"schema": schema})
	if rec := e.do(t, http.MethodPost, "/api/internal/questionnaire-templates", string(body), withCookie(tokenAdmin)); rec.Code != http.StatusCreated || fq.schema != schema {
		t.Errorf("create = %d %s, schema %q", rec.Code, rec.Body, fq.schema)
	}
}
