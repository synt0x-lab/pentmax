package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/api/portalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// QuestionnaireAdmin manages questionnaire templates and questionnaires
// (questionnaire.Service). Engagement functions take the caller's internal
// or portal query scope.
type QuestionnaireAdmin interface {
	ListTemplates(ctx context.Context) ([]questionnaire.TemplateSummary, error)
	GetTemplate(ctx context.Context, tid id.ID) (questionnaire.TemplateDoc, error)
	CreateTemplate(ctx context.Context, a audit.Actor, schema []byte) (questionnaire.TemplateDoc, error)
	UpdateTemplate(ctx context.Context, a audit.Actor, tid id.ID, version uint32, schema []byte) (questionnaire.TemplateDoc, error)
	DeleteTemplate(ctx context.Context, a audit.Actor, tid id.ID, version uint32) error

	List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]questionnaire.Summary, error)
	Get(ctx context.Context, sc policy.InternalScope, eid, qid id.ID) (questionnaire.Questionnaire, error)
	Send(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, tid id.ID) (questionnaire.Questionnaire, error)
	Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, qid id.ID, version uint32) error
	Return(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, qid id.ID, version uint32, reason string) (questionnaire.Questionnaire, error)
	Proposals(ctx context.Context, sc policy.InternalScope, eid, qid id.ID) ([]questionnaire.Proposal, error)
	Convert(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, qid id.ID, version uint32, items []scope.Input) (questionnaire.ConvertResult, error)

	PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]questionnaire.Summary, error)
	PortalGet(ctx context.Context, sc policy.PortalScope, eid, qid id.ID) (questionnaire.Questionnaire, error)
	Save(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, qid id.ID, version uint32, answers []byte) (questionnaire.Questionnaire, error)
	Submit(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, qid id.ID, version uint32, answers []byte) (questionnaire.Questionnaire, error)
}

// noQuestionnaires is used without a database (unit tests): nothing exists.
type noQuestionnaires struct{}

func (noQuestionnaires) ListTemplates(context.Context) ([]questionnaire.TemplateSummary, error) {
	return nil, nil
}

func (noQuestionnaires) GetTemplate(context.Context, id.ID) (questionnaire.TemplateDoc, error) {
	return questionnaire.TemplateDoc{}, questionnaire.ErrNotFound
}

func (noQuestionnaires) CreateTemplate(context.Context, audit.Actor, []byte) (questionnaire.TemplateDoc, error) {
	return questionnaire.TemplateDoc{}, errors.New("no database")
}

func (noQuestionnaires) UpdateTemplate(context.Context, audit.Actor, id.ID, uint32, []byte) (questionnaire.TemplateDoc, error) {
	return questionnaire.TemplateDoc{}, questionnaire.ErrNotFound
}

func (noQuestionnaires) DeleteTemplate(context.Context, audit.Actor, id.ID, uint32) error {
	return questionnaire.ErrNotFound
}

func (noQuestionnaires) List(context.Context, policy.InternalScope, id.ID) ([]questionnaire.Summary, error) {
	return nil, questionnaire.ErrNotFound
}

func (noQuestionnaires) Get(context.Context, policy.InternalScope, id.ID, id.ID) (questionnaire.Questionnaire, error) {
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (noQuestionnaires) Send(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (questionnaire.Questionnaire, error) {
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (noQuestionnaires) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return questionnaire.ErrNotFound
}

func (noQuestionnaires) Return(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, string) (questionnaire.Questionnaire, error) {
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (noQuestionnaires) Proposals(context.Context, policy.InternalScope, id.ID, id.ID) ([]questionnaire.Proposal, error) {
	return nil, questionnaire.ErrNotFound
}

func (noQuestionnaires) Convert(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, []scope.Input) (questionnaire.ConvertResult, error) {
	return questionnaire.ConvertResult{}, questionnaire.ErrNotFound
}

func (noQuestionnaires) PortalList(context.Context, policy.PortalScope, id.ID) ([]questionnaire.Summary, error) {
	return nil, questionnaire.ErrNotFound
}

func (noQuestionnaires) PortalGet(context.Context, policy.PortalScope, id.ID, id.ID) (questionnaire.Questionnaire, error) {
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (noQuestionnaires) Save(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID, uint32, []byte) (questionnaire.Questionnaire, error) {
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (noQuestionnaires) Submit(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID, uint32, []byte) (questionnaire.Questionnaire, error) {
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

// questionnairesAPI implements the questionnaire routes of the internal
// API. Template reads are open to internal users and changes to admins
// (route policies); engagement routes are open to internal users and the
// service limits them to engagements within their scope.
type questionnairesAPI struct {
	svc QuestionnaireAdmin
	log *slog.Logger
}

func (a *questionnairesAPI) listTemplates(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.ListTemplates(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.QuestionnaireTemplateList{
		Templates: make([]internalapi.QuestionnaireTemplateSummary, 0, len(list)),
		Example:   string(questionnaire.Example()),
	}
	for _, t := range list {
		out.Templates = append(out.Templates, internalapi.QuestionnaireTemplateSummary{
			Id: t.ID, Title: t.Title, QuestionCount: t.QuestionCount, Version: int(t.Version),
			CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *questionnairesAPI) getTemplate(w http.ResponseWriter, r *http.Request, tid id.ID) {
	t, err := a.svc.GetTemplate(r.Context(), tid)
	a.respondTemplate(w, r, http.StatusOK, t, err)
}

func (a *questionnairesAPI) createTemplate(w http.ResponseWriter, r *http.Request) {
	var req internalapi.QuestionnaireTemplateInput
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.svc.CreateTemplate(r.Context(), actorOf(r), []byte(req.Schema))
	a.respondTemplate(w, r, http.StatusCreated, t, err)
}

func (a *questionnairesAPI) updateTemplate(w http.ResponseWriter, r *http.Request, tid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	var req internalapi.QuestionnaireTemplateInput
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.svc.UpdateTemplate(r.Context(), actorOf(r), tid, version, []byte(req.Schema))
	a.respondTemplate(w, r, http.StatusOK, t, err)
}

func (a *questionnairesAPI) deleteTemplate(w http.ResponseWriter, r *http.Request, tid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	if err := a.svc.DeleteTemplate(r.Context(), actorOf(r), tid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *questionnairesAPI) respondTemplate(w http.ResponseWriter, r *http.Request, status int, t questionnaire.TemplateDoc, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, t.Version)
	writeJSON(w, status, internalapi.QuestionnaireTemplate{
		Id: t.ID, Title: t.Title, QuestionCount: t.QuestionCount, Version: int(t.Version),
		CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, Schema: t.Schema,
	})
}

func (a *questionnairesAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := a.svc.List(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.QuestionnaireList{Questionnaires: make([]internalapi.QuestionnaireSummary, 0, len(list))}
	for _, s := range list {
		out.Questionnaires = append(out.Questionnaires, internalapi.QuestionnaireSummary{
			Id: s.ID, TemplateId: s.TemplateID, Title: s.Title, State: internalapi.QuestionnaireState(s.State),
			ReturnReason: optString(s.ReturnReason), SentAt: s.SentAt, AnsweredAt: s.AnsweredAt,
			SubmittedAt: s.SubmittedAt, ConvertedAt: s.ConvertedAt, Version: int(s.Version),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *questionnairesAPI) get(w http.ResponseWriter, r *http.Request, eid, qid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	q, err := a.svc.Get(r.Context(), sc, eid, qid)
	a.respond(w, r, http.StatusOK, q, err)
}

func (a *questionnairesAPI) send(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.SendQuestionnaireRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	q, err := a.svc.Send(r.Context(), sc, actorOf(r), eid, req.TemplateId)
	a.respond(w, r, http.StatusCreated, q, err)
}

func (a *questionnairesAPI) delete(w http.ResponseWriter, r *http.Request, eid, qid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.svc.Delete(r.Context(), sc, actorOf(r), eid, qid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *questionnairesAPI) returnToClient(w http.ResponseWriter, r *http.Request, eid, qid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ReturnQuestionnaireRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	q, err := a.svc.Return(r.Context(), sc, actorOf(r), eid, qid, version, req.Reason)
	a.respond(w, r, http.StatusOK, q, err)
}

func (a *questionnairesAPI) proposals(w http.ResponseWriter, r *http.Request, eid, qid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	ps, err := a.svc.Proposals(r.Context(), sc, eid, qid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.QuestionnaireProposals{Proposals: make([]internalapi.QuestionnaireProposal, 0, len(ps))}
	for _, p := range ps {
		out.Proposals = append(out.Proposals, internalapi.QuestionnaireProposal{
			Question: p.Question, Line: p.Line, Input: p.Input, Type: internalapi.ScopeItemType(p.Type),
			InScope: p.InScope, Value: p.Value, Reason: optString(p.Reason), Exists: p.Exists, Repeated: p.Repeated,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *questionnairesAPI) convert(w http.ResponseWriter, r *http.Request, eid, qid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ConvertQuestionnaireRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	items := make([]scope.Input, 0, len(req.Items))
	for _, it := range req.Items {
		items = append(items, scopeInput(it))
	}
	res, err := a.svc.Convert(r.Context(), sc, actorOf(r), eid, qid, version, items)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, res.Version)
	writeJSON(w, http.StatusOK, internalapi.ConvertQuestionnaireResult{Added: res.Added, InScope: res.InScope})
}

func (a *questionnairesAPI) respond(w http.ResponseWriter, r *http.Request, status int, q questionnaire.Questionnaire, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, q.Version)
	writeJSON(w, status, internalapi.Questionnaire{
		Id: q.ID, TemplateId: q.TemplateID, Title: q.Title, State: internalapi.QuestionnaireState(q.State),
		ReturnReason: optString(q.ReturnReason), SentAt: q.SentAt, AnsweredAt: q.AnsweredAt,
		SubmittedAt: q.SubmittedAt, ConvertedAt: q.ConvertedAt, Version: int(q.Version),
		Schema: json.RawMessage(q.Schema), Answers: json.RawMessage(q.Answers), Editable: q.Editable,
		SentBy: q.SentBy, SubmittedBy: q.SubmittedBy, ConvertedBy: q.ConvertedBy,
	})
}

// writeError maps questionnaire errors to problem responses with fixed
// texts.
func (a *questionnairesAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var te *questionnaire.TemplateError
	var ie *questionnaire.InputError
	var rows *scope.ImportError
	switch {
	case errors.As(err, &te):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidTemplate, Field: te.Path, Reason: te.Reason,
			Detail: "The template is not valid.",
		})
	case errors.As(err, &ie):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: ie.Field, Reason: ie.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.As(err, &rows):
		out := make([]problemRow, 0, len(rows.Rows))
		for _, re := range rows.Rows {
			out = append(out, problemRow{Row: re.Row, Field: re.Field, Reason: re.Reason})
		}
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidRows, Rows: out,
			Detail: "Some items are not valid or already in the scope; nothing was added.",
		})
	default:
		writeQuestionnaireError(w, r, a.log, err)
	}
}

// writeQuestionnaireError maps the errors both surfaces share.
func writeQuestionnaireError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	var ae *questionnaire.AnswerError
	switch {
	case errors.Is(err, questionnaire.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, questionnaire.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, questionnaire.ErrDuplicateTitle):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codeDuplicateTitle, Field: "title",
			Detail: "Another template has this title.",
		})
	case errors.Is(err, questionnaire.ErrTooManyTemplates):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyTemplates, "There are too many questionnaire templates.")
	case errors.Is(err, questionnaire.ErrTooManyQuestionnaires):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyQuestionnaires, "This engagement has too many questionnaires.")
	case errors.Is(err, questionnaire.ErrEngagementState):
		writeProblemCode(w, r, http.StatusConflict, codeEngagementState,
			"Questionnaires can be sent and answered while the engagement is in scoping, ready or testing.")
	case errors.Is(err, questionnaire.ErrSubmitted):
		writeProblemCode(w, r, http.StatusConflict, codeQuestionnaireSubmitted, "The questionnaire has been submitted.")
	case errors.Is(err, questionnaire.ErrNotSubmitted):
		writeProblemCode(w, r, http.StatusConflict, codeQuestionnaireNotSubmitted, "The questionnaire has not been submitted.")
	case errors.As(err, &ae):
		fields := make([]problemField, 0, len(ae.Fields))
		for _, f := range ae.Fields {
			fields = append(fields, problemField{Field: f.Field, Reason: f.Reason})
		}
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidAnswers, Fields: fields,
			Detail: "Some answers are not valid.",
		})
	default:
		log.ErrorContext(r.Context(), "questionnaire request failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

// portalQuestionnairesAPI implements the questionnaire routes of the
// portal API, through the portal query scope.
type portalQuestionnairesAPI struct {
	svc   QuestionnaireAdmin
	reads *portalReadsAPI
	log   *slog.Logger
}

func (a *portalQuestionnairesAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	list, err := a.svc.PortalList(r.Context(), sc, eid)
	if err != nil {
		writeQuestionnaireError(w, r, a.log, err)
		return
	}
	out := portalapi.PortalQuestionnaireList{Questionnaires: make([]portalapi.PortalQuestionnaireSummary, 0, len(list))}
	for _, s := range list {
		out.Questionnaires = append(out.Questionnaires, portalapi.PortalQuestionnaireSummary{
			Id: s.ID, Title: s.Title, State: portalapi.PortalQuestionnaireState(s.State), Editable: s.Editable,
			ReturnReason: optString(s.ReturnReason), SentAt: s.SentAt, AnsweredAt: s.AnsweredAt,
			SubmittedAt: s.SubmittedAt, Version: int(s.Version),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *portalQuestionnairesAPI) get(w http.ResponseWriter, r *http.Request, eid, qid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	q, err := a.svc.PortalGet(r.Context(), sc, eid, qid)
	a.respond(w, r, q, err)
}

func (a *portalQuestionnairesAPI) answer(w http.ResponseWriter, r *http.Request, eid, qid id.ID, ifMatch *string, submit bool) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	var req portalapi.PortalAnswersRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	save := a.svc.Save
	if submit {
		save = a.svc.Submit
	}
	q, err := save(r.Context(), sc, actorOf(r), eid, qid, version, req.Answers)
	a.respond(w, r, q, err)
}

func (a *portalQuestionnairesAPI) respond(w http.ResponseWriter, r *http.Request, q questionnaire.Questionnaire, err error) {
	if err != nil {
		writeQuestionnaireError(w, r, a.log, err)
		return
	}
	setETag(w, q.Version)
	writeJSON(w, http.StatusOK, portalapi.PortalQuestionnaire{
		Id: q.ID, Title: q.Title, State: portalapi.PortalQuestionnaireState(q.State), Editable: q.Editable,
		ReturnReason: optString(q.ReturnReason), SentAt: q.SentAt, AnsweredAt: q.AnsweredAt,
		SubmittedAt: q.SubmittedAt, Version: int(q.Version),
		Schema: json.RawMessage(q.Schema), Answers: json.RawMessage(q.Answers),
	})
}

// optString maps "" to a missing member.
func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
