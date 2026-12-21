//go:build integration

package questionnaire_test

import (
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	svc   *questionnaire.Service
	db    *sql.DB
	q     *store.Queries
	audit *audit.Log
	// all is the admin's scope, pete's a pentester assigned to nothing.
	all, pete policy.InternalScope
	ada       audit.Actor
	// carol is a portal user of client acme; dave of another client.
	carol, dave     policy.PortalScope
	carolA          audit.Actor
	acme, otherClnt id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, nil, nil)
	e := &env{svc: questionnaire.New(questionnaire.Options{DB: pool, Audit: rec}), db: pool, q: store.New(pool), audit: rec}
	user := func(email string, role identity.Role) id.ID {
		uid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := e.q.CreateUser(t.Context(), store.CreateUserParams{ID: uid, Email: email, DisplayName: "U", Role: string(role)}); err != nil {
			t.Fatal(err)
		}
		return uid
	}
	ada := user("ada@example.test", identity.RoleAdmin)
	pete := user("pete@example.test", identity.RolePentester)
	e.all, _ = policy.InternalScopeFor(identity.Principal{UserID: ada, Role: identity.RoleAdmin, State: identity.StateFull})
	e.pete, _ = policy.InternalScopeFor(identity.Principal{UserID: pete, Role: identity.RolePentester, State: identity.StateFull})
	e.ada = audit.Actor{UserID: ada, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	portalUser := func(email string) (policy.PortalScope, id.ID, id.ID) {
		uid := user(email, identity.RoleClient)
		cid, err := dbtest.LinkPortalUser(t.Context(), pool, uid)
		if err != nil {
			t.Fatal(err)
		}
		sc, ok := policy.PortalScopeFor(identity.Principal{UserID: uid, Role: identity.RoleClient, State: identity.StateFull}, cid)
		if !ok {
			t.Fatal("no portal scope")
		}
		return sc, cid, uid
	}
	var carolID id.ID
	e.carol, e.acme, carolID = portalUser("carol@example.test")
	e.dave, e.otherClnt, _ = portalUser("dave@example.test")
	e.carolA = audit.Actor{UserID: carolID, Source: audit.SourceHTTP, ClientIP: "203.0.113.9"}
	return e
}

// engagement creates an engagement of client cid in state st.
func (e *env) engagement(t *testing.T, cid id.ID, st lifecycle.State) id.ID {
	t.Helper()
	eid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.q.CreateEngagement(t.Context(), store.CreateEngagementParams{
		ID: eid, ClientID: id.NullID{ID: cid, Valid: true}, Name: "Web " + eid.String(), ReportLocale: "en", OwnerID: e.ada.UserID,
	}); err != nil {
		t.Fatal(err)
	}
	e.setState(t, eid, st)
	return eid
}

func (e *env) setState(t *testing.T, eid id.ID, st lifecycle.State) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), "UPDATE engagements SET state = ?, state_changed_at = NOW(6) WHERE id = ?", string(st), eid); err != nil {
		t.Fatal(err)
	}
}

func (e *env) template(t *testing.T) questionnaire.TemplateDoc {
	t.Helper()
	tpl, err := e.svc.CreateTemplate(t.Context(), e.ada, questionnaire.Example())
	if err != nil {
		t.Fatal(err)
	}
	return tpl
}

func TestTemplates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	tpl := e.template(t)
	if tpl.Title != "Web application and external network test" || tpl.QuestionCount != 11 || tpl.Version != 1 ||
		tpl.Schema != string(questionnaire.Example()) {
		t.Fatalf("created = %+v", tpl.TemplateSummary)
	}
	if _, err := e.svc.CreateTemplate(ctx, e.ada, questionnaire.Example()); !errors.Is(err, questionnaire.ErrDuplicateTitle) {
		t.Errorf("duplicate title: %v", err)
	}
	var te *questionnaire.TemplateError
	if _, err := e.svc.CreateTemplate(ctx, e.ada, []byte(`{"$ref":"https://example.test/"}`)); !errors.As(err, &te) {
		t.Errorf("invalid: %v", err)
	}
	renamed := []byte(strings.Replace(string(questionnaire.Example()), `"title": "Web application and external network test"`, `"title": "Web only"`, 1))
	if _, err := e.svc.UpdateTemplate(ctx, e.ada, tpl.ID, 7, renamed); !errors.Is(err, questionnaire.ErrVersionMismatch) {
		t.Errorf("stale update: %v", err)
	}
	up, err := e.svc.UpdateTemplate(ctx, e.ada, tpl.ID, 1, renamed)
	if err != nil || up.Title != "Web only" || up.Version != 2 {
		t.Fatalf("update = %+v %v", up.TemplateSummary, err)
	}
	if list, err := e.svc.ListTemplates(ctx); err != nil || len(list) != 1 || list[0].Title != "Web only" {
		t.Errorf("list = %+v %v", list, err)
	}
	if err := e.svc.DeleteTemplate(ctx, e.ada, tpl.ID, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.GetTemplate(ctx, tpl.ID); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("deleted: %v", err)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionQuestionnaireTemplateCreate, audit.OutcomeSuccess)
	if !ok || ev.Details["questions"] != "11" || ev.TargetID != tpl.ID {
		t.Errorf("create event = %+v", ev)
	}
}

func TestQuestionnaireLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	tpl := e.template(t)
	eid := e.engagement(t, e.acme, lifecycle.Draft)

	// Nothing is sent while the engagement is a draft.
	if _, err := e.svc.Send(ctx, e.all, e.ada, eid, tpl.ID); !errors.Is(err, questionnaire.ErrEngagementState) {
		t.Fatalf("send to draft: %v", err)
	}
	e.setState(t, eid, lifecycle.Scoping)
	var ie *questionnaire.InputError
	if _, err := e.svc.Send(ctx, e.all, e.ada, eid, eid); !errors.As(err, &ie) || ie.Field != "template_id" {
		t.Errorf("unknown template: %v", err)
	}
	// A pentester outside the team does not see the engagement.
	if _, err := e.svc.Send(ctx, e.pete, e.ada, eid, tpl.ID); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("send outside the scope: %v", err)
	}
	qn, err := e.svc.Send(ctx, e.all, e.ada, eid, tpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if qn.State != questionnaire.StateOpen || !qn.Editable || qn.Answers != "{}" || qn.TemplateID == nil || qn.Version != 1 {
		t.Fatalf("sent = %+v", qn.Summary)
	}
	// The snapshot survives the template's deletion.
	if err := e.svc.DeleteTemplate(ctx, e.ada, tpl.ID, 1); err != nil {
		t.Fatal(err)
	}
	if got, err := e.svc.Get(ctx, e.all, eid, qn.ID); err != nil || got.Schema != string(questionnaire.Example()) || got.TemplateID != nil {
		t.Fatalf("after template deletion = %+v %v", got.Summary, err)
	}

	// The client saves a draft, then submits.
	list, err := e.svc.PortalList(ctx, e.carol, eid)
	if err != nil || len(list) != 1 || !list[0].Editable {
		t.Fatalf("portal list = %+v %v", list, err)
	}
	draft := []byte(`{"applications":["https://app.example.test/","not a url"],"domains":["example.test"],"environment":"Staging"}`)
	saved, err := e.svc.Save(ctx, e.carol, e.carolA, eid, qn.ID, 1, draft)
	if err != nil || saved.Version != 2 || saved.AnsweredAt == nil || !strings.Contains(saved.Answers, `"environment":"Staging"`) {
		t.Fatalf("save = %+v %v", saved, err)
	}
	if _, err := e.svc.Save(ctx, e.carol, e.carolA, eid, qn.ID, 1, draft); !errors.Is(err, questionnaire.ErrVersionMismatch) {
		t.Errorf("stale save: %v", err)
	}
	var ae *questionnaire.AnswerError
	if _, err := e.svc.Save(ctx, e.carol, e.carolA, eid, qn.ID, 2, []byte(`{"environment":"Mars"}`)); !errors.As(err, &ae) {
		t.Errorf("invalid draft: %v", err)
	}
	// "roles" is shown only while "authenticated" is yes: an
	// answer to it while hidden is refused, in a draft too, and not stored.
	if _, err := e.svc.Save(ctx, e.carol, e.carolA, eid, qn.ID, 2, []byte(`{"authenticated":false,"roles":["Customer"]}`)); !errors.As(err, &ae) ||
		!slices.Equal(ae.Fields, []questionnaire.FieldError{{Field: "roles", Reason: questionnaire.ReasonHidden}}) {
		t.Errorf("hidden answer in a draft: %v", err)
	}
	if got, err := e.svc.PortalGet(ctx, e.carol, eid, qn.ID); err != nil || got.Version != 2 || strings.Contains(got.Answers, "roles") {
		t.Errorf("after the refused draft = %+v %v", got.Summary, err)
	}
	if _, err := e.svc.Submit(ctx, e.carol, e.carolA, eid, qn.ID, 2, draft); !errors.As(err, &ae) ||
		ae.Fields[0] != (questionnaire.FieldError{Field: "contact_during_test", Reason: questionnaire.ReasonRequired}) {
		t.Errorf("incomplete submission: %v", err)
	}
	full := []byte(`{"applications":["https://app.example.test/","not a url"],"domains":["example.test"],` +
		`"environment":"Staging","contact_during_test":"Carol, +36 1 234 5678"}`)
	sub, err := e.svc.Submit(ctx, e.carol, e.carolA, eid, qn.ID, 2, full)
	if err != nil || sub.State != questionnaire.StateSubmitted || sub.Editable || sub.SubmittedAt == nil {
		t.Fatalf("submit = %+v %v", sub.Summary, err)
	}
	if _, err := e.svc.Save(ctx, e.carol, e.carolA, eid, qn.ID, 3, full); !errors.Is(err, questionnaire.ErrSubmitted) {
		t.Errorf("save after submission: %v", err)
	}
	if err := e.svc.Delete(ctx, e.all, e.ada, eid, qn.ID, 3); !errors.Is(err, questionnaire.ErrSubmitted) {
		t.Errorf("delete submitted: %v", err)
	}

	// The tester converts: an item the scope has already refuses the
	// whole request.
	props, err := e.svc.Proposals(ctx, e.all, eid, qn.ID)
	if err != nil || len(props) != 3 || props[1].Reason == "" || props[2].Value != "example.test" {
		t.Fatalf("proposals = %+v %v", props, err)
	}
	items := []scope.Input{
		{Type: "url", Value: props[0].Value, InScope: true, Notes: "From the questionnaire"},
		{Type: "domain", Value: "example.test", InScope: true},
	}
	if _, err := e.svc.Convert(ctx, e.all, e.ada, eid, qn.ID, 3, append(items, items[1])); !isRows(err) {
		t.Errorf("repeated item: %v", err)
	}
	if _, err := e.svc.Convert(ctx, e.pete, e.ada, eid, qn.ID, 3, items); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("convert outside the scope: %v", err)
	}
	res, err := e.svc.Convert(ctx, e.all, e.ada, eid, qn.ID, 3, items)
	if err != nil || res.Added != 2 || res.InScope != 2 || res.Version != 4 {
		t.Fatalf("convert = %+v %v", res, err)
	}
	if _, err := e.svc.Convert(ctx, e.all, e.ada, eid, qn.ID, 4, items[1:]); !isRows(err) {
		t.Errorf("converting an existing target again: %v", err)
	}
	if props, _ := e.svc.Proposals(ctx, e.all, eid, qn.ID); !props[0].Exists || !props[2].Exists {
		t.Errorf("proposals after conversion = %+v", props)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM scope_items WHERE engagement_id = ?", eid).Scan(&n); err != nil || n != 2 {
		t.Errorf("scope items = %d %v", n, err)
	}

	// Returned with a reason, changed and submitted again.
	if _, err := e.svc.Return(ctx, e.all, e.ada, eid, qn.ID, 4, "  "); !errors.As(err, &ie) || ie.Reason != questionnaire.ReasonRequired {
		t.Errorf("empty reason: %v", err)
	}
	ret, err := e.svc.Return(ctx, e.all, e.ada, eid, qn.ID, 4, "Please add the staging URL.")
	if err != nil || ret.State != questionnaire.StateOpen || ret.ReturnReason != "Please add the staging URL." || ret.ConvertedAt == nil {
		t.Fatalf("return = %+v %v", ret.Summary, err)
	}
	if _, err := e.svc.Return(ctx, e.all, e.ada, eid, qn.ID, 5, "Again"); !errors.Is(err, questionnaire.ErrNotSubmitted) {
		t.Errorf("return an open questionnaire: %v", err)
	}
	if _, err := e.svc.Convert(ctx, e.all, e.ada, eid, qn.ID, 5, items); !errors.Is(err, questionnaire.ErrNotSubmitted) {
		t.Errorf("convert an open questionnaire: %v", err)
	}
	if err := e.svc.Delete(ctx, e.all, e.ada, eid, qn.ID, 5); !errors.Is(err, questionnaire.ErrSubmitted) {
		t.Errorf("delete a returned questionnaire: %v", err)
	}
	again, err := e.svc.Submit(ctx, e.carol, e.carolA, eid, qn.ID, 5, full)
	if err != nil || again.ReturnReason != "" {
		t.Fatalf("resubmit = %+v %v", again.Summary, err)
	}

	// After testing, the client can no longer answer.
	other, err := e.svc.Send(ctx, e.all, e.ada, eid, mustTemplate(t, e).ID)
	if err != nil {
		t.Fatal(err)
	}
	e.setState(t, eid, lifecycle.Reporting)
	if _, err := e.svc.Save(ctx, e.carol, e.carolA, eid, other.ID, 1, []byte(`{}`)); !errors.Is(err, questionnaire.ErrEngagementState) {
		t.Errorf("save while reporting: %v", err)
	}
	if got, _ := e.svc.PortalGet(ctx, e.carol, eid, other.ID); got.Editable {
		t.Error("editable while reporting")
	}
	// Never submitted: it can be withdrawn.
	if err := e.svc.Delete(ctx, e.all, e.ada, eid, other.ID, 1); err != nil {
		t.Errorf("delete open: %v", err)
	}

	// The audit log has the events, never the answers or the reason.
	for _, action := range []string{
		audit.ActionQuestionnaireSend, audit.ActionQuestionnaireSave, audit.ActionQuestionnaireSubmit,
		audit.ActionQuestionnaireConvert, audit.ActionQuestionnaireReturn, audit.ActionQuestionnaireDelete,
	} {
		if _, ok := audittest.Find(t, e.db, action, audit.OutcomeSuccess); !ok {
			t.Errorf("no %s event", action)
		}
	}
	if ev, _ := audittest.Find(t, e.db, audit.ActionQuestionnaireConvert, audit.OutcomeSuccess); ev.Details["added"] != "2" {
		t.Errorf("convert event = %+v", ev.Details)
	}
	for _, r := range audittest.Records(t, e.db) {
		for _, secret := range []string{"app.example.test", "Staging", "staging URL", "+36"} {
			if strings.Contains(r.Details, secret) {
				t.Errorf("audit record %s contains %q", r.Action, secret)
			}
		}
	}
	audittest.Verify(t, e.db)
}

func mustTemplate(t *testing.T, e *env) questionnaire.TemplateDoc {
	t.Helper()
	list, err := e.svc.ListTemplates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) > 0 {
		tpl, err := e.svc.GetTemplate(t.Context(), list[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		return tpl
	}
	return e.template(t)
}

func isRows(err error) bool {
	var ie *scope.ImportError
	return errors.As(err, &ie)
}

func TestPortalScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	tpl := e.template(t)
	own := e.engagement(t, e.acme, lifecycle.Testing)
	qn, err := e.svc.Send(ctx, e.all, e.ada, own, tpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Another client's portal user: not found, like a missing one.
	if _, err := e.svc.PortalList(ctx, e.dave, own); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("foreign list: %v", err)
	}
	if _, err := e.svc.PortalGet(ctx, e.dave, own, qn.ID); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("foreign get: %v", err)
	}
	if _, err := e.svc.Save(ctx, e.dave, e.carolA, own, qn.ID, 1, []byte(`{}`)); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("foreign save: %v", err)
	}
	// A questionnaire addressed through another engagement is not found.
	otherEng := e.engagement(t, e.acme, lifecycle.Testing)
	if _, err := e.svc.PortalGet(ctx, e.carol, otherEng, qn.ID); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("wrong engagement: %v", err)
	}
	// Back to draft (internal preparation): hidden from the portal.
	e.setState(t, own, lifecycle.Draft)
	if _, err := e.svc.PortalGet(ctx, e.carol, own, qn.ID); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("draft engagement: %v", err)
	}
	// Pentesters outside the team see nothing internally.
	if _, err := e.svc.Get(ctx, e.pete, own, qn.ID); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("pentester outside the team: %v", err)
	}
	if _, err := e.svc.List(ctx, e.pete, own); !errors.Is(err, questionnaire.ErrNotFound) {
		t.Errorf("pentester list: %v", err)
	}
}

func TestLimitAndPurge(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	tpl := e.template(t)
	eid := e.engagement(t, e.acme, lifecycle.Ready)
	for range questionnaire.MaxQuestionnaires {
		if _, err := e.svc.Send(ctx, e.all, e.ada, eid, tpl.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Send(ctx, e.all, e.ada, eid, tpl.ID); !errors.Is(err, questionnaire.ErrTooManyQuestionnaires) {
		t.Errorf("one too many: %v", err)
	}

	e.setState(t, eid, lifecycle.Cancelled)
	var name string
	var version uint32
	if err := e.db.QueryRowContext(ctx, "SELECT name, version FROM engagements WHERE id = ?", eid).Scan(&name, &version); err != nil {
		t.Fatal(err)
	}
	lc := lifecycle.New(lifecycle.Options{DB: e.db, Audit: e.audit, Keys: audittest.Keyring(t)})
	if err := lc.Purge(ctx, e.all, e.ada, eid, version, name); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM questionnaires WHERE engagement_id = ?", eid).Scan(&n); err != nil || n != 0 {
		t.Errorf("questionnaires after purge = %d %v", n, err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeSuccess); !ok ||
		ev.Details["questionnaires_deleted"] != "20" {
		t.Errorf("purge event = %+v", ev.Details)
	}
}
