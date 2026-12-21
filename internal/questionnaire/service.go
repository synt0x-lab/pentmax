// Package questionnaire implements scoping questionnaires: organization-wide templates in a small JSON Schema subset,
// questionnaires sent to the client of an engagement with a snapshot of
// their template, the client's answers validated against that snapshot,
// and the conversion of target list answers into scope items, which the
// tester confirms item by item.
//
// Invariants enforced here, not in the callers:
//
//   - Answers are stored only after validation against the questionnaire's
//     snapshot: a draft against the schema without its minimums, a
//     submission against the whole schema. What was validated is what is
//     stored (canonical JSON).
//
//   - The client changes a questionnaire only while it is open and the
//     engagement is active (scoping, ready, testing). A submitted
//     questionnaire is locked until the team returns it; one that was ever
//     submitted cannot be deleted (the purge removes it).
//
//   - Nothing becomes a scope item without the tester's request naming it;
//     the items are added all or nothing (scope.AddRows).
//
//   - Every change is audited in its transaction, without
//     answers or texts.
//
// Authorization: the route policies decide who may call which function
// (templates: internal users read, admins change; questionnaires: the
// engagement's team through the internal scope; answers: portal users
// through the portal scope).
package questionnaire

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits.
const (
	MaxTemplates      = 200
	MaxQuestionnaires = 20
	MaxReturnReason   = 2000
)

// States of a questionnaire.
const (
	StateOpen      = string(store.QuestionnairesStateOpen)
	StateSubmitted = string(store.QuestionnairesStateSubmitted)
)

var (
	// ErrNotFound means there is no such engagement, questionnaire or
	// template within the caller's scope.
	ErrNotFound = errors.New("not found")
	// ErrVersionMismatch means the object changed since the caller read it.
	ErrVersionMismatch = errors.New("changed in the meantime")
	// ErrDuplicateTitle means another template has the title.
	ErrDuplicateTitle = errors.New("a template with this title exists")
	// ErrTooManyTemplates means MaxTemplates is reached.
	ErrTooManyTemplates = errors.New("too many questionnaire templates")
	// ErrTooManyQuestionnaires means the engagement has MaxQuestionnaires.
	ErrTooManyQuestionnaires = errors.New("too many questionnaires")
	// ErrEngagementState means the engagement is not active: questionnaires
	// cannot be sent or answered.
	ErrEngagementState = errors.New("the engagement is not active")
	// ErrSubmitted means the questionnaire is (or was) submitted: the client
	// cannot change it, and it cannot be deleted.
	ErrSubmitted = errors.New("the questionnaire is submitted")
	// ErrNotSubmitted means the questionnaire is open: it cannot be
	// returned or converted.
	ErrNotSubmitted = errors.New("the questionnaire is not submitted")
)

// InputError reports an invalid field of a request.
type InputError struct{ Field, Reason string }

func (e *InputError) Error() string { return e.Field + ": " + e.Reason }

//go:embed example.json
var example []byte

// Example returns the built-in example template, a starting point for
// administrators.
func Example() []byte { return example }

// Active reports whether the client may answer the questionnaires of an
// engagement in state st, and the team send new ones.
func Active(st lifecycle.State) bool {
	return st == lifecycle.Scoping || st == lifecycle.Ready || st == lifecycle.Testing
}

// TemplateSummary is a template without its schema.
type TemplateSummary struct {
	ID            id.ID
	Title         string
	QuestionCount int
	Version       uint32
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// TemplateDoc is a template with its schema text.
type TemplateDoc struct {
	TemplateSummary
	Schema string
}

// Summary is a questionnaire without schema and answers.
type Summary struct {
	ID           id.ID
	TemplateID   *id.ID
	Title        string
	State        string
	ReturnReason string
	SentAt       time.Time
	AnsweredAt   *time.Time
	SubmittedAt  *time.Time
	ConvertedAt  *time.Time
	Version      uint32
	// Editable means the client may change the answers now: open, and the
	// engagement is active. Not computed for the internal list.
	Editable bool
}

// Questionnaire is a questionnaire with its schema snapshot and answers.
type Questionnaire struct {
	Summary
	Schema      string
	Answers     string
	SentBy      id.ID
	SubmittedBy *id.ID
	ConvertedBy *id.ID
}

// ConvertResult counts the scope items a conversion added; Version is the
// questionnaire's new version.
type ConvertResult struct {
	Added, InScope int
	Version        uint32
}

// Service manages questionnaire templates and questionnaires.
type Service struct {
	q     *store.Queries
	audit audit.Auditor
	now   func() time.Time
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Now defaults to time.Now.
	Now func() time.Time
}

// New returns a questionnaire service.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, now: o.Now}
}

// ListTemplates returns every template, by title.
func (s *Service) ListTemplates(ctx context.Context) ([]TemplateSummary, error) {
	rows, err := s.q.ListQuestionnaireTemplates(ctx, MaxTemplates)
	if err != nil {
		return nil, fmt.Errorf("listing questionnaire templates: %w", err)
	}
	out := make([]TemplateSummary, 0, len(rows))
	for _, r := range rows {
		out = append(out, TemplateSummary{
			ID: r.ID, Title: r.Title, QuestionCount: int(r.QuestionCount), Version: r.Version,
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

// GetTemplate returns a template with its schema.
func (s *Service) GetTemplate(ctx context.Context, tid id.ID) (TemplateDoc, error) {
	return getTemplate(ctx, s.q, tid)
}

func getTemplate(ctx context.Context, q *store.Queries, tid id.ID) (TemplateDoc, error) {
	r, err := q.GetQuestionnaireTemplate(ctx, tid)
	if errors.Is(err, sql.ErrNoRows) {
		return TemplateDoc{}, ErrNotFound
	}
	if err != nil {
		return TemplateDoc{}, fmt.Errorf("reading questionnaire template: %w", err)
	}
	return TemplateDoc{
		TemplateSummary: TemplateSummary{
			ID: r.ID, Title: r.Title, QuestionCount: int(r.QuestionCount), Version: r.Version,
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		},
		Schema: r.SchemaText,
	}, nil
}

// CreateTemplate stores a new template (ParseTemplate: a *TemplateError
// for an invalid one).
func (s *Service) CreateTemplate(ctx context.Context, a audit.Actor, schema []byte) (TemplateDoc, error) {
	t, err := ParseTemplate(schema)
	if err != nil {
		return TemplateDoc{}, err
	}
	tid, err := id.New()
	if err != nil {
		return TemplateDoc{}, err
	}
	var out TemplateDoc
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if n, err := q.CountQuestionnaireTemplates(ctx); err != nil {
			return fmt.Errorf("counting questionnaire templates: %w", err)
		} else if n >= MaxTemplates {
			return ErrTooManyTemplates
		}
		if err := q.CreateQuestionnaireTemplate(ctx, store.CreateQuestionnaireTemplateParams{
			ID: tid, Title: t.Title, SchemaText: string(schema), QuestionCount: uint16(len(t.Questions)), //nolint:gosec // at most MaxQuestions
			CreatedBy: a.UserID,
		}); err != nil {
			return mapDuplicate(err, "creating questionnaire template")
		}
		record(a.Event(audit.ActionQuestionnaireTemplateCreate, audit.OutcomeSuccess, tid, map[string]string{
			"questions": strconv.Itoa(len(t.Questions)),
		}))
		out, err = getTemplate(ctx, q, tid)
		return err
	})
	return out, err
}

// UpdateTemplate replaces the schema of a template last read at version.
// Questionnaires sent from it keep their snapshot.
func (s *Service) UpdateTemplate(ctx context.Context, a audit.Actor, tid id.ID, version uint32, schema []byte) (TemplateDoc, error) {
	t, err := ParseTemplate(schema)
	if err != nil {
		return TemplateDoc{}, err
	}
	var out TemplateDoc
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockTemplate(ctx, q, tid, version); err != nil {
			return err
		}
		if err := q.UpdateQuestionnaireTemplate(ctx, store.UpdateQuestionnaireTemplateParams{
			Title: t.Title, SchemaText: string(schema), QuestionCount: uint16(len(t.Questions)), ID: tid, //nolint:gosec // at most MaxQuestions
		}); err != nil {
			return mapDuplicate(err, "updating questionnaire template")
		}
		record(a.Event(audit.ActionQuestionnaireTemplateUpdate, audit.OutcomeSuccess, tid, map[string]string{
			"questions": strconv.Itoa(len(t.Questions)),
		}))
		out, err = getTemplate(ctx, q, tid)
		return err
	})
	return out, err
}

// DeleteTemplate deletes a template last read at version. Questionnaires
// sent from it keep their snapshot.
func (s *Service) DeleteTemplate(ctx context.Context, a audit.Actor, tid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockTemplate(ctx, q, tid, version); err != nil {
			return err
		}
		if err := q.DeleteQuestionnaireTemplate(ctx, tid); err != nil {
			return fmt.Errorf("deleting questionnaire template: %w", err)
		}
		record(a.Event(audit.ActionQuestionnaireTemplateDelete, audit.OutcomeSuccess, tid, nil))
		return nil
	})
}

func lockTemplate(ctx context.Context, q *store.Queries, tid id.ID, version uint32) error {
	r, err := q.LockQuestionnaireTemplate(ctx, tid)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking questionnaire template: %w", err)
	}
	if r.Version != version {
		return ErrVersionMismatch
	}
	return nil
}

// List returns the questionnaires of an engagement within sc.
func (s *Service) List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Summary, error) {
	if _, err := s.q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID}); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := s.q.ListQuestionnaires(ctx, store.ListQuestionnairesParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxQuestionnaires,
	})
	if err != nil {
		return nil, fmt.Errorf("listing questionnaires: %w", err)
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		out = append(out, Summary{
			ID: r.ID, TemplateID: optID(r.TemplateID), Title: r.Title, State: string(r.State),
			ReturnReason: r.ReturnReason.String, SentAt: r.SentAt, AnsweredAt: optTime(r.AnsweredAt),
			SubmittedAt: optTime(r.SubmittedAt), ConvertedAt: optTime(r.ConvertedAt), Version: r.Version,
		})
	}
	return out, nil
}

// Get returns a questionnaire of an engagement within sc.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, eid, qid id.ID) (Questionnaire, error) {
	return get(ctx, s.q, sc, eid, qid)
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, qid id.ID) (Questionnaire, error) {
	r, err := q.GetQuestionnaire(ctx, store.GetQuestionnaireParams{ID: qid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Questionnaire{}, ErrNotFound
	}
	if err != nil {
		return Questionnaire{}, fmt.Errorf("reading questionnaire: %w", err)
	}
	return Questionnaire{
		Summary: Summary{
			ID: r.ID, TemplateID: optID(r.TemplateID), Title: r.Title, State: string(r.State),
			ReturnReason: r.ReturnReason.String, SentAt: r.SentAt, AnsweredAt: optTime(r.AnsweredAt),
			SubmittedAt: optTime(r.SubmittedAt), ConvertedAt: optTime(r.ConvertedAt), Version: r.Version,
			Editable: r.State == store.QuestionnairesStateOpen && Active(lifecycle.State(r.EngagementState)),
		},
		Schema: r.SchemaText, Answers: r.Answers, SentBy: r.SentBy, SubmittedBy: optID(r.SubmittedBy), ConvertedBy: optID(r.ConvertedBy),
	}, nil
}

// Send sends a questionnaire from template tid to the client of an active
// engagement: it stores a snapshot of the template.
func (s *Service) Send(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, tid id.ID) (Questionnaire, error) {
	qid, err := id.New()
	if err != nil {
		return Questionnaire{}, err
	}
	var out Questionnaire
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		e, err := q.LockEngagementForChange(ctx, store.LockEngagementForChangeParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
		if errors.Is(err, sql.ErrNoRows) || (err == nil && lifecycle.State(e.State) == lifecycle.Purged) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking engagement: %w", err)
		}
		if !Active(lifecycle.State(e.State)) {
			return ErrEngagementState
		}
		tpl, err := getTemplate(ctx, q, tid)
		if errors.Is(err, ErrNotFound) {
			return &InputError{Field: "template_id", Reason: "not_found"}
		}
		if err != nil {
			return err
		}
		// The stored template was valid when it was saved; check the snapshot
		// again against today's rules.
		if _, err := ParseTemplate([]byte(tpl.Schema)); err != nil {
			return &InputError{Field: "template_id", Reason: ReasonInvalid}
		}
		if n, err := q.CountQuestionnaires(ctx, eid); err != nil {
			return fmt.Errorf("counting questionnaires: %w", err)
		} else if n >= MaxQuestionnaires {
			return ErrTooManyQuestionnaires
		}
		if err := q.CreateQuestionnaire(ctx, store.CreateQuestionnaireParams{
			ID: qid, EngagementID: eid, TemplateID: id.NullID{ID: tid, Valid: true}, Title: tpl.Title,
			SchemaText: tpl.Schema, SentBy: a.UserID, SentAt: s.now().UTC(),
		}); err != nil {
			return fmt.Errorf("creating questionnaire: %w", err)
		}
		record(a.Event(audit.ActionQuestionnaireSend, audit.OutcomeSuccess, eid, map[string]string{
			"questionnaire_id": qid.String(), "template_id": tid.String(), "questions": strconv.Itoa(tpl.QuestionCount),
		}))
		out, err = get(ctx, q, sc, eid, qid)
		return err
	})
	return out, err
}

// Delete deletes a questionnaire last read at version that was never
// submitted.
func (s *Service) Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, qid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		r, err := lockQuestionnaire(ctx, q, sc, eid, qid, version)
		if err != nil {
			return err
		}
		if r.SubmittedAt.Valid {
			return ErrSubmitted
		}
		if err := q.DeleteQuestionnaire(ctx, store.DeleteQuestionnaireParams{ID: qid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting questionnaire: %w", err)
		}
		record(a.Event(audit.ActionQuestionnaireDelete, audit.OutcomeSuccess, eid, map[string]string{
			"questionnaire_id": qid.String(),
		}))
		return nil
	})
}

// Return reopens a submitted questionnaire last read at version for the
// client, with the reason the client sees.
func (s *Service) Return(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, qid id.ID, version uint32, reason string) (Questionnaire, error) {
	text, ok := validate.Text(reason, MaxReturnReason)
	switch {
	case !ok:
		return Questionnaire{}, &InputError{Field: "reason", Reason: ReasonInvalid}
	case text == "":
		return Questionnaire{}, &InputError{Field: "reason", Reason: ReasonRequired}
	}
	var out Questionnaire
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		r, err := lockQuestionnaire(ctx, q, sc, eid, qid, version)
		if err != nil {
			return err
		}
		if r.State != store.QuestionnairesStateSubmitted {
			return ErrNotSubmitted
		}
		if err := q.ReturnQuestionnaire(ctx, store.ReturnQuestionnaireParams{
			ReturnReason: sql.NullString{String: text, Valid: true}, ID: qid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("returning questionnaire: %w", err)
		}
		record(a.Event(audit.ActionQuestionnaireReturn, audit.OutcomeSuccess, eid, map[string]string{
			"questionnaire_id": qid.String(),
		}))
		out, err = get(ctx, q, sc, eid, qid)
		return err
	})
	return out, err
}

// Proposals parses the target list answers of a questionnaire into the
// scope items its template proposes, against the engagement's scope.
func (s *Service) Proposals(ctx context.Context, sc policy.InternalScope, eid, qid id.ID) ([]Proposal, error) {
	qn, err := get(ctx, s.q, sc, eid, qid)
	if err != nil {
		return nil, err
	}
	t, err := ParseTemplate([]byte(qn.Schema))
	if err != nil {
		return nil, fmt.Errorf("parsing questionnaire snapshot: %w", err)
	}
	items, err := scope.ListItems(ctx, s.q, sc, eid)
	if err != nil {
		return nil, err
	}
	return t.Proposals(qn.Answers, items)
}

// Convert adds the scope items the tester confirmed for a submitted
// questionnaire last read at version, all or nothing (scope.AddRows: a
// *scope.ImportError names the invalid items by position). A questionnaire
// may be converted again, e.g. after it was returned and resubmitted.
func (s *Service) Convert(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, qid id.ID, version uint32, items []scope.Input) (ConvertResult, error) {
	rows, rowErrs := scope.ParseInputs(items)
	var out ConvertResult
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		r, err := lockQuestionnaire(ctx, q, sc, eid, qid, version)
		if err != nil {
			return err
		}
		if r.State != store.QuestionnairesStateSubmitted {
			return ErrNotSubmitted
		}
		if rowErrs != nil {
			return &scope.ImportError{Rows: rowErrs}
		}
		in, err := scope.AddRows(ctx, q, sc, eid, rows)
		if err != nil {
			return err
		}
		if err := q.MarkQuestionnaireConverted(ctx, store.MarkQuestionnaireConvertedParams{
			ConvertedBy: id.NullID{ID: a.UserID, Valid: true}, ConvertedAt: sql.NullTime{Time: s.now().UTC(), Valid: true},
			ID: qid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("marking questionnaire converted: %w", err)
		}
		record(a.Event(audit.ActionQuestionnaireConvert, audit.OutcomeSuccess, eid, map[string]string{
			"questionnaire_id": qid.String(), "added": strconv.Itoa(len(rows)),
			"in_scope": strconv.Itoa(in), "out_of_scope": strconv.Itoa(len(rows) - in),
		}))
		out = ConvertResult{Added: len(rows), InScope: in, Version: version + 1}
		return nil
	})
	return out, err
}

// lockQuestionnaire locks an engagement's content through sc (refusing a
// tombstone and a closed or cancelled engagement, lifecycle.ErrFrozen) and
// then its questionnaire, and checks the version.
func lockQuestionnaire(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, qid id.ID, version uint32) (store.LockQuestionnaireRow, error) {
	e, err := q.LockEngagement(ctx, store.LockEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return store.LockQuestionnaireRow{}, ErrNotFound
	} else if err != nil {
		return store.LockQuestionnaireRow{}, fmt.Errorf("locking engagement: %w", err)
	}
	if lifecycle.Frozen(lifecycle.State(e.State)) {
		return store.LockQuestionnaireRow{}, lifecycle.ErrFrozen
	}
	r, err := q.LockQuestionnaire(ctx, store.LockQuestionnaireParams{ID: qid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("locking questionnaire: %w", err)
	}
	if r.Version != version {
		return r, ErrVersionMismatch
	}
	return r, nil
}

// PortalList returns the questionnaires of an engagement that the portal
// shows to the scope's client.
func (s *Service) PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]Summary, error) {
	client := id.NullID{ID: sc.ClientID(), Valid: true}
	e, err := s.q.PortalGetEngagement(ctx, store.PortalGetEngagementParams{ID: eid, PortalClientID: client})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := s.q.PortalListQuestionnaires(ctx, store.PortalListQuestionnairesParams{
		EngagementID: eid, PortalClientID: client, Limit: MaxQuestionnaires,
	})
	if err != nil {
		return nil, fmt.Errorf("listing questionnaires: %w", err)
	}
	active := Active(lifecycle.State(e.State))
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		out = append(out, Summary{
			ID: r.ID, Title: r.Title, State: string(r.State), ReturnReason: r.ReturnReason.String,
			SentAt: r.SentAt, AnsweredAt: optTime(r.AnsweredAt), SubmittedAt: optTime(r.SubmittedAt), Version: r.Version,
			Editable: active && r.State == store.QuestionnairesStateOpen,
		})
	}
	return out, nil
}

// PortalGet returns a questionnaire of an engagement the portal shows to
// the scope's client.
func (s *Service) PortalGet(ctx context.Context, sc policy.PortalScope, eid, qid id.ID) (Questionnaire, error) {
	return portalGet(ctx, s.q, sc, eid, qid)
}

func portalGet(ctx context.Context, q *store.Queries, sc policy.PortalScope, eid, qid id.ID) (Questionnaire, error) {
	r, err := q.PortalGetQuestionnaire(ctx, store.PortalGetQuestionnaireParams{
		ID: qid, EngagementID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true},
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Questionnaire{}, ErrNotFound
	}
	if err != nil {
		return Questionnaire{}, fmt.Errorf("reading questionnaire: %w", err)
	}
	return Questionnaire{
		Summary: Summary{
			ID: r.ID, Title: r.Title, State: string(r.State), ReturnReason: r.ReturnReason.String,
			SentAt: r.SentAt, AnsweredAt: optTime(r.AnsweredAt), SubmittedAt: optTime(r.SubmittedAt), Version: r.Version,
			Editable: r.State == store.QuestionnairesStateOpen && Active(lifecycle.State(r.EngagementState)),
		},
		Schema: r.SchemaText, Answers: r.Answers,
	}, nil
}

// Save stores the client's draft answers of an open questionnaire last read
// at version (an *AnswerError for invalid ones).
func (s *Service) Save(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, qid id.ID, version uint32, answers []byte) (Questionnaire, error) {
	return s.answer(ctx, sc, a, eid, qid, version, answers, false)
}

// Submit stores the client's final answers of an open questionnaire last
// read at version and locks it.
func (s *Service) Submit(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, qid id.ID, version uint32, answers []byte) (Questionnaire, error) {
	return s.answer(ctx, sc, a, eid, qid, version, answers, true)
}

func (s *Service) answer(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, qid id.ID, version uint32, answers []byte, submit bool) (Questionnaire, error) {
	var out Questionnaire
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		r, err := q.PortalLockQuestionnaire(ctx, store.PortalLockQuestionnaireParams{
			ID: qid, EngagementID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true},
		})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking questionnaire: %w", err)
		}
		if r.Version != version {
			return ErrVersionMismatch
		}
		if r.State != store.QuestionnairesStateOpen {
			return ErrSubmitted
		}
		if !Active(lifecycle.State(r.EngagementState)) {
			return ErrEngagementState
		}
		t, err := ParseTemplate([]byte(r.SchemaText))
		if err != nil {
			return fmt.Errorf("parsing questionnaire snapshot: %w", err)
		}
		canonical, err := t.Validate(answers, !submit)
		if err != nil {
			return err
		}
		now := sql.NullTime{Time: s.now().UTC(), Valid: true}
		action := audit.ActionQuestionnaireSave
		if submit {
			action = audit.ActionQuestionnaireSubmit
			err = q.SubmitQuestionnaire(ctx, store.SubmitQuestionnaireParams{
				Answers: canonical, AnsweredAt: now, SubmittedBy: id.NullID{ID: a.UserID, Valid: true}, SubmittedAt: now,
				ID: qid, EngagementID: eid,
			})
		} else {
			err = q.SaveQuestionnaireAnswers(ctx, store.SaveQuestionnaireAnswersParams{
				Answers: canonical, AnsweredAt: now, ID: qid, EngagementID: eid,
			})
		}
		if err != nil {
			return fmt.Errorf("storing answers: %w", err)
		}
		record(a.Event(action, audit.OutcomeSuccess, eid, map[string]string{
			"questionnaire_id": qid.String(), "answered": strconv.Itoa(t.answered(canonical)),
		}))
		out, err = portalGet(ctx, q, sc, eid, qid)
		return err
	})
	return out, err
}

// answered counts the questions with an answer (an array counts when it is
// not empty).
func (t *Template) answered(canonical string) int {
	tree, err := parseTree([]byte(canonical))
	if err != nil || tree.kind != kindObject {
		return 0
	}
	n := 0
	for _, q := range t.Questions {
		if v, ok := tree.obj[q.Name]; ok && (v.kind != kindArray || len(v.arr) > 0) {
			n++
		}
	}
	return n
}

// mysqlDuplicateKey is ER_DUP_ENTRY; its message quotes the value, so the
// driver error is mapped and never logged.
const mysqlDuplicateKey = 1062

func mapDuplicate(err error, op string) error {
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == mysqlDuplicateKey {
		return ErrDuplicateTitle
	}
	return fmt.Errorf("%s: %w", op, err)
}

func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}

func optTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}

func optID(v id.NullID) *id.ID {
	if !v.Valid {
		return nil
	}
	x := v.ID
	return &x
}
