//go:build integration

package checklist_test

import (
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/checklist"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	db                    *sql.DB
	svc                   *checklist.Service
	findings              *findings.Service
	ada, pete             audit.Actor
	adaSc, peteSc, paulSc policy.InternalScope
	own, foreign          id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	e := &env{
		db: pool, svc: checklist.New(checklist.Options{DB: pool, Audit: rec}),
		findings: findings.New(findings.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t)}),
	}
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.adaSc = scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)
	cl, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(t.Context(), e.adaSc, e.ada, clients.ClientInput{Name: "ACME Ltd"})
	if err != nil {
		t.Fatal(err)
	}
	eng := engagements.New(engagements.Options{DB: pool, Audit: rec})
	for _, p := range []struct {
		dst   *id.ID
		owner id.ID
	}{{&e.own, peteID}, {&e.foreign, paulID}} {
		g, err := eng.Create(t.Context(), e.adaSc, e.ada, engagements.NewEngagement{ClientID: cl.ID, Name: "Web", OwnerID: p.owner})
		if err != nil {
			t.Fatal(err)
		}
		*p.dst = g.ID
	}
	return e
}

func scopeOf(t *testing.T, uid id.ID, role identity.Role) policy.InternalScope {
	t.Helper()
	sc, ok := policy.InternalScopeFor(identity.Principal{UserID: uid, Role: role, State: identity.StateFull})
	if !ok {
		t.Fatalf("no scope for %s", role)
	}
	return sc
}

func (e *env) user(t *testing.T, email string, role identity.Role) id.ID {
	t.Helper()
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.New(e.db).CreateUser(t.Context(), store.CreateUserParams{
		ID: uid, Email: email, DisplayName: strings.Split(email, "@")[0], Role: string(role),
	}); err != nil {
		t.Fatal(err)
	}
	return uid
}

func (e *env) finding(t *testing.T, sc policy.InternalScope, a audit.Actor, eid id.ID, title string) id.ID {
	t.Helper()
	f, err := e.findings.Create(t.Context(), sc, a, eid, findings.Input{Title: title, Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	return f.ID
}

func TestChecklistLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	tpl, err := e.svc.CreateTemplate(ctx, e.pete, checklist.Example())
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Version != 1 || tpl.ItemCount != checklist.Example().Content.ItemCount() || tpl.Sections != 5 {
		t.Fatalf("template = %+v", tpl.TemplateSummary)
	}

	run, err := e.svc.CreateRun(ctx, e.peteSc, e.pete, e.own, tpl.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if run.Name != tpl.Name || run.Counts.Total != tpl.ItemCount || run.Counts.Open != tpl.ItemCount || *run.TemplateID != tpl.ID {
		t.Fatalf("run = %+v", run.Run)
	}
	guided := run.Items[2]
	if guided.Guidance == "" || guided.GuidanceDoc.Type != markdown.TypeDocument || len(guided.GuidanceDoc.Children) == 0 {
		t.Fatalf("guidance = %+v", guided)
	}

	// A later change of the template does not change the run.
	in := checklist.Example()
	in.Content.Sections[0].Items[0].Title = "Changed"
	tpl2, err := e.svc.UpdateTemplate(ctx, e.pete, tpl.ID, tpl.Version, in)
	if err != nil || tpl2.Version != 2 {
		t.Fatalf("update: %v %+v", err, tpl2.TemplateSummary)
	}
	if _, err := e.svc.UpdateTemplate(ctx, e.pete, tpl.ID, 1, in); !errors.Is(err, checklist.ErrVersionMismatch) {
		t.Errorf("stale update: %v", err)
	}
	if same, err := e.svc.UpdateTemplate(ctx, e.pete, tpl.ID, 2, in); err != nil || same.Version != 2 {
		t.Errorf("unchanged save: %v %d", err, same.Version)
	}
	got, err := e.svc.GetRun(ctx, e.peteSc, e.pete.UserID, e.own, run.ID)
	if err != nil || got.Items[0].Title != run.Items[0].Title {
		t.Fatalf("run after template change: %v %q", err, got.Items[0].Title)
	}

	// Items: status, note, findings of the own engagement only.
	item := run.Items[0]
	own := e.finding(t, e.peteSc, e.pete, e.own, "Weak lockout")
	foreign := e.finding(t, e.adaSc, e.ada, e.foreign, "Foreign")
	for _, tc := range []struct {
		in            checklist.ItemInput
		field, reason string
	}{
		{checklist.ItemInput{Status: checklist.StatusFinding, FindingIDs: []id.ID{foreign}}, "finding_ids", checklist.ReasonUnknownFinding},
		{checklist.ItemInput{Status: checklist.StatusFinding, FindingIDs: []id.ID{own, foreign}}, "finding_ids", checklist.ReasonUnknownFinding},
		{checklist.ItemInput{Status: checklist.StatusFinding}, "finding_ids", checklist.ReasonRequired},
	} {
		_, err := e.svc.UpdateItem(ctx, e.peteSc, e.pete, e.own, run.ID, item.ID, item.Version, tc.in)
		var fe *checklist.FieldError
		if !errors.As(err, &fe) || fe.Field != tc.field || fe.Reason != tc.reason {
			t.Errorf("%+v: %v", tc.in, err)
		}
	}
	after, err := e.svc.UpdateItem(ctx, e.peteSc, e.pete, e.own, run.ID, item.ID, item.Version, checklist.ItemInput{
		Status: checklist.StatusFinding, Note: "Five tries, no lockout.", FindingIDs: []id.ID{own},
	})
	if err != nil {
		t.Fatal(err)
	}
	it := after.Items[0]
	if it.Status != checklist.StatusFinding || it.Version != 2 || len(it.Findings) != 1 || it.Findings[0].ID != own ||
		it.UpdatedBy == nil || it.UpdatedBy.ID != e.pete.UserID || after.Counts.Finding != 1 {
		t.Fatalf("item = %+v", it)
	}
	if _, err := e.svc.UpdateItem(ctx, e.peteSc, e.pete, e.own, run.ID, item.ID, 1, checklist.ItemInput{Status: checklist.StatusOpen}); !errors.Is(err, checklist.ErrVersionMismatch) {
		t.Errorf("stale item: %v", err)
	}
	// Deleting the finding removes the link, the status stays.
	if err := e.findings.Delete(ctx, e.peteSc, e.pete, e.own, own, 1); err != nil {
		t.Fatal(err)
	}
	if got, err := e.svc.GetRun(ctx, e.peteSc, e.pete.UserID, e.own, run.ID); err != nil || len(got.Items[0].Findings) != 0 ||
		got.Items[0].Status != checklist.StatusFinding {
		t.Errorf("after finding deletion: %v %+v", err, got.Items[0])
	}

	// Other users' engagements: everything is missing.
	if _, err := e.svc.ListRuns(ctx, e.paulSc, e.own); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("foreign list: %v", err)
	}
	if _, err := e.svc.GetRun(ctx, e.paulSc, e.pete.UserID, e.own, run.ID); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("foreign get: %v", err)
	}
	if _, err := e.svc.GetRun(ctx, e.adaSc, e.ada.UserID, e.foreign, run.ID); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("run under another engagement: %v", err)
	}
	if _, err := e.svc.UpdateItem(ctx, e.paulSc, e.pete, e.own, run.ID, item.ID, 2, checklist.ItemInput{Status: checklist.StatusOpen}); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("foreign update: %v", err)
	}
	if err := e.svc.DeleteRun(ctx, e.paulSc, e.pete, e.own, run.ID); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("foreign delete: %v", err)
	}
	if _, err := e.svc.CreateRun(ctx, e.paulSc, e.pete, e.own, tpl.ID, ""); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("foreign create: %v", err)
	}

	// Deleting the template keeps the run.
	if err := e.svc.DeleteTemplate(ctx, e.ada, tpl.ID, 2); err != nil {
		t.Fatal(err)
	}
	runs, err := e.svc.ListRuns(ctx, e.peteSc, e.own)
	if err != nil || len(runs) != 1 || runs[0].TemplateID != nil || runs[0].Counts.Finding != 1 {
		t.Fatalf("runs after template deletion: %v %+v", err, runs)
	}
	if _, err := e.svc.CreateRun(ctx, e.peteSc, e.pete, e.own, tpl.ID, ""); err == nil {
		t.Error("run from a deleted template")
	}
	if err := e.svc.DeleteRun(ctx, e.peteSc, e.pete, e.own, run.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteRun(ctx, e.peteSc, e.pete, e.own, run.ID); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM checklist_items WHERE engagement_id = ?`, e.own).Scan(&n); err != nil || n != 0 {
		t.Errorf("items left: %d %v", n, err)
	}
}

func TestChecklistLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	tpl, err := e.svc.CreateTemplate(ctx, e.pete, checklist.TemplateInput{
		Name: "Tiny", Content: checklist.Content{Sections: []checklist.Section{{Title: "S", Items: []checklist.Item{{Title: "I"}}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range checklist.MaxRuns {
		if _, err := e.svc.CreateRun(ctx, e.peteSc, e.pete, e.own, tpl.ID, "Run "+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.CreateRun(ctx, e.peteSc, e.pete, e.own, tpl.ID, ""); !errors.Is(err, checklist.ErrTooMany) {
		t.Errorf("run over the limit: %v", err)
	}
	var fe *checklist.FieldError
	if _, err := e.svc.CreateRun(ctx, e.peteSc, e.pete, e.foreign, id.ID{1}, ""); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("foreign engagement first: %v", err)
	}
	missing, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateRun(ctx, e.adaSc, e.ada, e.foreign, missing, ""); !errors.As(err, &fe) || fe.Reason != checklist.ReasonUnknownTemplate {
		t.Errorf("unknown template: %v", err)
	}
	// A purged engagement is gone.
	if _, err := e.db.ExecContext(ctx, `UPDATE engagements SET state = 'purged', purged_at = NOW(6), client_name = 'ACME Ltd', purge_report = '{"mode":"manual","deleted":{},"files":0}' WHERE id = ?`, e.own); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ListRuns(ctx, e.adaSc, e.own); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("purged engagement: %v", err)
	}
}
