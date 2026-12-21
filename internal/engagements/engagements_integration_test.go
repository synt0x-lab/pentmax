//go:build integration

package engagements_test

import (
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	svc     *engagements.Service
	clients *clients.Service
	db      *sql.DB
	ada     audit.Actor
	// all is the admin scope; pete and paul are pentesters' scopes.
	all, pete, paul policy.InternalScope
	peteID, paulID  id.ID
	client          id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	e := &env{
		svc:     engagements.New(engagements.Options{DB: pool, Audit: rec}),
		clients: clients.New(clients.Options{DB: pool, Audit: rec}),
		db:      pool,
	}
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	e.peteID = e.user(t, "pete@example.test", identity.RolePentester)
	e.paulID = e.user(t, "paul@example.test", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.all = scope(t, adaID, identity.RoleAdmin)
	e.pete = scope(t, e.peteID, identity.RolePentester)
	e.paul = scope(t, e.paulID, identity.RolePentester)
	c, err := e.clients.Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: "ACME Ltd", Notes: "internal only"})
	if err != nil {
		t.Fatal(err)
	}
	e.client = c.ID
	return e
}

func scope(t *testing.T, uid id.ID, role identity.Role) policy.InternalScope {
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

func (e *env) mustCreate(t *testing.T, name string, owner id.ID) engagements.Engagement {
	t.Helper()
	g, err := e.svc.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{ClientID: e.client, Name: name, OwnerID: owner})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func team(g engagements.Engagement) []id.ID {
	out := make([]id.ID, 0, len(g.Team))
	for _, m := range g.Team {
		out = append(out, m.UserID)
	}
	return out
}

func TestLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	g, err := e.svc.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{
		ClientID: e.client, Name: "  Web app test ", Description: "scope\r\nnotes", OwnerID: e.peteID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if g.Name != "Web app test" || g.Description != "scope\nnotes" || g.ReportLocale != engagements.DefaultLocale ||
		g.Version != 1 || g.Client.ID != e.client || g.Client.Name != "ACME Ltd" || g.Owner.ID != e.peteID {
		t.Fatalf("created %+v", g)
	}
	if got := team(g); !slices.Equal(got, []id.ID{e.peteID}) || !g.Team[0].Active || g.Team[0].Role != identity.RolePentester {
		t.Fatalf("owner not assigned: %+v", g.Team)
	}

	// Changing the owner assigns the new one; the old one stays.
	g2, err := e.svc.Update(t.Context(), e.all, e.ada, g.ID, 1, engagements.Update{Name: "Web app test", OwnerID: e.paulID})
	if err != nil || g2.Version != 2 || g2.Owner.ID != e.paulID || len(g2.Team) != 2 {
		t.Fatalf("update = %+v, %v", g2, err)
	}
	// A stale version is refused, an unchanged save keeps the version.
	if _, err := e.svc.Update(t.Context(), e.all, e.ada, g.ID, 1, engagements.Update{Name: "x", OwnerID: e.paulID}); !errors.Is(err, engagements.ErrVersionMismatch) {
		t.Errorf("stale update = %v", err)
	}
	if g3, err := e.svc.Update(t.Context(), e.all, e.ada, g.ID, 2, engagements.Update{Name: "Web app test ", OwnerID: e.paulID}); err != nil || g3.Version != 2 {
		t.Errorf("unchanged update = %+v, %v", g3, err)
	}

	// The owner cannot be unassigned; others can, idempotently.
	if err := e.svc.Unassign(t.Context(), e.all, e.ada, g.ID, e.paulID); !errors.Is(err, engagements.ErrOwnerAssignment) {
		t.Errorf("unassign owner = %v", err)
	}
	for range 2 {
		if err := e.svc.Unassign(t.Context(), e.all, e.ada, g.ID, e.peteID); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := e.svc.Assign(t.Context(), e.all, e.ada, g.ID, e.peteID); err != nil {
			t.Fatal(err)
		}
	}
	cur, _ := e.svc.Get(t.Context(), e.all, g.ID)
	if len(cur.Team) != 2 || cur.Version != 2 {
		t.Errorf("team changes touched the version or lost a member: %+v", cur)
	}

	// The client of an engagement cannot be deleted.
	c, _ := e.clients.Get(t.Context(), e.all, e.client)
	if err := e.clients.Delete(t.Context(), e.all, e.ada, e.client, c.Version); !errors.Is(err, clients.ErrClientInUse) {
		t.Errorf("delete client in use = %v", err)
	}

	if err := e.svc.Delete(t.Context(), e.all, e.ada, g.ID, 1); !errors.Is(err, engagements.ErrVersionMismatch) {
		t.Errorf("stale delete = %v", err)
	}
	if err := e.svc.Delete(t.Context(), e.all, e.ada, g.ID, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(t.Context(), e.all, g.ID); !errors.Is(err, engagements.ErrNotFound) {
		t.Errorf("get deleted = %v", err)
	}
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM engagement_assignments WHERE engagement_id = ?`, g.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("assignments left = %d, %v", n, err)
	}
	if err := e.clients.Delete(t.Context(), e.all, e.ada, e.client, c.Version); err != nil {
		t.Errorf("delete client without engagements = %v", err)
	}
}

func TestValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	missing, _ := id.New()
	for name, tc := range map[string]struct {
		in    engagements.NewEngagement
		field string
		err   error
	}{
		"empty name":     {engagements.NewEngagement{ClientID: e.client, Name: " ", OwnerID: e.peteID}, "name", nil},
		"long name":      {engagements.NewEngagement{ClientID: e.client, Name: strings.Repeat("x", engagements.MaxName+1), OwnerID: e.peteID}, "name", nil},
		"long text":      {engagements.NewEngagement{ClientID: e.client, Name: "x", Description: strings.Repeat("x", engagements.MaxDescription+1), OwnerID: e.peteID}, "description", nil},
		"locale":         {engagements.NewEngagement{ClientID: e.client, Name: "x", ReportLocale: "hu", OwnerID: e.peteID}, "report_locale", nil},
		"no client":      {engagements.NewEngagement{Name: "x", OwnerID: e.peteID}, "client_id", nil},
		"missing client": {engagements.NewEngagement{ClientID: missing, Name: "x", OwnerID: e.peteID}, "client_id", nil},
		"missing owner":  {engagements.NewEngagement{ClientID: e.client, Name: "x", OwnerID: missing}, "", engagements.ErrNotAssignable},
	} {
		_, err := e.svc.Create(t.Context(), e.all, e.ada, tc.in)
		var fe *engagements.FieldError
		switch {
		case tc.field != "":
			if !errors.As(err, &fe) || fe.Field != tc.field {
				t.Errorf("%s: err = %v, want field %s", name, err, tc.field)
			}
		case !errors.Is(err, tc.err):
			t.Errorf("%s: err = %v, want %v", name, err, tc.err)
		}
	}
	if list, _ := e.svc.List(t.Context(), e.all); len(list) != 0 {
		t.Errorf("invalid input created %d engagements", len(list))
	}
}

// TestConfiguredLocales: engagements choose from reports.locales; a locale
// removed from the configuration stays on an engagement until it is changed.
func TestConfiguredLocales(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := audittest.New(t, e.db, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	withDE := engagements.New(engagements.Options{DB: e.db, Audit: rec, Locales: []string{"en", "de"}})

	g, err := withDE.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{ClientID: e.client, Name: "x", ReportLocale: "de", OwnerID: e.peteID})
	if err != nil || g.ReportLocale != "de" {
		t.Fatalf("create with de = %+v, %v", g, err)
	}
	// The default service (en only) keeps de on a save that does not change it ...
	g, err = e.svc.Update(t.Context(), e.all, e.ada, g.ID, g.Version, engagements.Update{Name: "y", ReportLocale: "de", OwnerID: e.peteID})
	if err != nil || g.ReportLocale != "de" || g.Name != "y" {
		t.Fatalf("keep removed locale = %+v, %v", g, err)
	}
	// ... but does not set it again once changed.
	g, err = e.svc.Update(t.Context(), e.all, e.ada, g.ID, g.Version, engagements.Update{Name: "y", ReportLocale: "en", OwnerID: e.peteID})
	if err != nil {
		t.Fatal(err)
	}
	var fe *engagements.FieldError
	if _, err := e.svc.Update(t.Context(), e.all, e.ada, g.ID, g.Version, engagements.Update{Name: "y", ReportLocale: "de", OwnerID: e.peteID}); !errors.As(err, &fe) || fe.Field != "report_locale" {
		t.Errorf("set removed locale = %v", err)
	}
}

// TestOnlyActiveInternalUsersAreAssignable: deactivated users and portal
// accounts cannot be owners or members.
func TestOnlyActiveInternalUsersAreAssignable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	g := e.mustCreate(t, "E", e.peteID)
	portal := e.user(t, "carol@example.test", identity.RoleClient)
	if _, err := dbtest.LinkPortalUser(t.Context(), e.db, portal); err != nil {
		t.Fatal(err)
	}
	gone := e.user(t, "gone@example.test", identity.RolePentester)
	if err := store.New(e.db).SetUserDeactivated(t.Context(), store.SetUserDeactivatedParams{
		ID: gone, DeactivatedAt: sql.NullTime{Time: time.Now(), Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []id.ID{portal, gone} {
		if err := e.svc.Assign(t.Context(), e.all, e.ada, g.ID, uid); !errors.Is(err, engagements.ErrNotAssignable) {
			t.Errorf("assign %s = %v", uid, err)
		}
		if _, err := e.svc.Update(t.Context(), e.all, e.ada, g.ID, g.Version, engagements.Update{Name: "E", OwnerID: uid}); !errors.Is(err, engagements.ErrNotAssignable) {
			t.Errorf("owner %s = %v", uid, err)
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementAssign, audit.OutcomeDenied); !ok || ev.Details["reason"] != "not_assignable" {
		t.Errorf("denied assignment not audited: %+v", ev)
	}
	if cur, _ := e.svc.Get(t.Context(), e.all, g.ID); len(cur.Team) != 1 || cur.Version != g.Version {
		t.Errorf("refused changes changed the engagement: %+v", cur)
	}
}

// TestPentestersSeeOnlyAssignedEngagements checks the query scope:
// a foreign engagement and its client behave like
// missing ones, and assignment changes take effect immediately.
func TestPentestersSeeOnlyAssignedEngagements(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	own := e.mustCreate(t, "Own", e.peteID)
	foreign := e.mustCreate(t, "Foreign", e.paulID)
	other, err := e.clients.Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: "Other Co"})
	if err != nil {
		t.Fatal(err)
	}
	foreignClient, err := e.svc.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{ClientID: other.ID, Name: "Other", OwnerID: e.paulID})
	if err != nil {
		t.Fatal(err)
	}

	list, err := e.svc.List(t.Context(), e.pete)
	if err != nil || len(list) != 1 || list[0].ID != own.ID {
		t.Fatalf("pentester list = %+v, %v", list, err)
	}
	if all, _ := e.svc.List(t.Context(), e.all); len(all) != 3 {
		t.Errorf("admin list = %d", len(all))
	}
	if _, err := e.svc.Get(t.Context(), e.pete, foreign.ID); !errors.Is(err, engagements.ErrNotFound) {
		t.Errorf("foreign engagement = %v", err)
	}
	// Changes through a pentester's scope cannot reach foreign engagements
	// either (defence in depth; the route policy already refuses them).
	if err := e.svc.Assign(t.Context(), e.pete, e.ada, foreign.ID, e.peteID); !errors.Is(err, engagements.ErrNotFound) {
		t.Errorf("assign through foreign scope = %v", err)
	}
	if err := e.svc.Delete(t.Context(), e.pete, e.ada, foreign.ID, foreign.Version); !errors.Is(err, engagements.ErrNotFound) {
		t.Errorf("delete through foreign scope = %v", err)
	}

	// Clients: the pentester sees the client of the own engagement, without
	// notes, and not the other client.
	cl, err := e.clients.List(t.Context(), e.pete)
	if err != nil || len(cl) != 1 || cl[0].ID != e.client {
		t.Fatalf("pentester clients = %+v, %v", cl, err)
	}
	c, err := e.clients.Get(t.Context(), e.pete, e.client)
	if err != nil || c.Notes != nil || c.Name != "ACME Ltd" {
		t.Errorf("pentester client = %+v, %v", c, err)
	}
	if c, _ := e.clients.Get(t.Context(), e.all, e.client); c.Notes == nil || *c.Notes != "internal only" {
		t.Errorf("admin client notes = %v", c.Notes)
	}
	if _, err := e.clients.Get(t.Context(), e.pete, other.ID); !errors.Is(err, clients.ErrNotFound) {
		t.Errorf("foreign client = %v", err)
	}
	if _, err := e.clients.Update(t.Context(), e.pete, e.ada, other.ID, other.Version, clients.ClientInput{Name: "x"}); !errors.Is(err, clients.ErrNotFound) {
		t.Errorf("update foreign client = %v", err)
	}

	// Assignment changes apply at once; unassigning removes access.
	if err := e.svc.Assign(t.Context(), e.all, e.ada, foreignClient.ID, e.peteID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.clients.Get(t.Context(), e.pete, other.ID); err != nil {
		t.Errorf("client after assignment = %v", err)
	}
	if err := e.svc.Unassign(t.Context(), e.all, e.ada, foreignClient.ID, e.peteID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(t.Context(), e.pete, foreignClient.ID); !errors.Is(err, engagements.ErrNotFound) {
		t.Errorf("engagement after unassignment = %v", err)
	}
}

// TestConcurrentAssignmentsDoNotDuplicate: assignments are a set.
func TestConcurrentAssignmentsDoNotDuplicate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	g := e.mustCreate(t, "E", e.peteID)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() { errs <- e.svc.Assign(t.Context(), e.all, e.ada, g.ID, e.paulID) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	cur, _ := e.svc.Get(t.Context(), e.all, g.ID)
	if len(cur.Team) != 2 {
		t.Errorf("team = %+v", cur.Team)
	}
	n := 0
	for _, ev := range audittest.Events(t, e.db) {
		if ev.Action == audit.ActionEngagementAssign && ev.Details["user_id"] == e.paulID.String() {
			n++
		}
	}
	if n != 1 {
		t.Errorf("assign events = %d, want 1", n)
	}
}

// TestAuditHoldsNoValues: engagement events carry IDs and field names only.
func TestAuditHoldsNoValues(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	secrets := []string{"Secret Project Name", "confidential scope description"}
	g, err := e.svc.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{
		ClientID: e.client, Name: secrets[0], Description: secrets[1], OwnerID: e.peteID,
	})
	if err != nil {
		t.Fatal(err)
	}
	g, err = e.svc.Update(t.Context(), e.all, e.ada, g.ID, g.Version, engagements.Update{Name: secrets[0] + "2", OwnerID: e.peteID})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(t.Context(), e.all, e.ada, g.ID, g.Version); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		audit.ActionEngagementCreate: false, audit.ActionEngagementUpdate: false,
		audit.ActionEngagementDelete: false, audit.ActionEngagementAssign: false,
	}
	for _, ev := range audittest.Events(t, e.db) {
		if _, ok := want[ev.Action]; !ok {
			continue
		}
		want[ev.Action] = true
		if ev.TargetID != g.ID || ev.ActorID != e.ada.UserID {
			t.Errorf("%s: target %s actor %s", ev.Action, ev.TargetID, ev.ActorID)
		}
		for k, v := range ev.Details {
			for _, s := range secrets {
				if strings.Contains(v, s) {
					t.Errorf("%s: detail %s holds a value", ev.Action, k)
				}
			}
		}
	}
	for action, seen := range want {
		if !seen {
			t.Errorf("no %s event", action)
		}
	}
	audittest.Verify(t, e.db)
}

// TestClosedEngagementKeepsItsDetails: a closed or cancelled engagement
// keeps its name, description and report locale; its owner can still be
// handed over (a user who leaves the team), and its team changed.
func TestClosedEngagementKeepsItsDetails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, st := range []lifecycle.State{lifecycle.Closed, lifecycle.Cancelled} {
		g := e.mustCreate(t, "Web "+string(st), e.peteID)
		if _, err := e.db.ExecContext(t.Context(), "UPDATE engagements SET state = ? WHERE id = ?", st, g.ID); err != nil {
			t.Fatal(err)
		}
		for _, in := range []engagements.Update{
			{Name: "Renamed", OwnerID: e.peteID, ReportLocale: g.ReportLocale},
			{Name: g.Name, Description: "changed", OwnerID: e.peteID, ReportLocale: g.ReportLocale},
		} {
			if _, err := e.svc.Update(t.Context(), e.all, e.ada, g.ID, g.Version, in); !errors.Is(err, lifecycle.ErrFrozen) {
				t.Errorf("%s: update %+v = %v", st, in, err)
			}
		}
		moved, err := e.svc.Update(t.Context(), e.all, e.ada, g.ID, g.Version,
			engagements.Update{Name: g.Name, OwnerID: e.paulID, ReportLocale: g.ReportLocale})
		if err != nil || moved.Owner.ID != e.paulID {
			t.Errorf("%s: owner handover = %+v, %v", st, moved.Owner, err)
		}
		if err := e.svc.Unassign(t.Context(), e.all, e.ada, g.ID, e.peteID); err != nil {
			t.Errorf("%s: unassign = %v", st, err)
		}
	}
}

func TestListCountsOpenFindingsBySeverity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	own := e.mustCreate(t, "Counted", e.peteID)
	foreign := e.mustCreate(t, "Foreign", e.paulID)
	add := func(eid id.ID, severity, remediation string) {
		t.Helper()
		fid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.ExecContext(t.Context(), `INSERT INTO findings
			(id, engagement_id, title, severity, description, impact, recommendation, refs, docs, docs_version,
			 created_by, updated_by, remediation_status)
			VALUES (?, ?, 'F', ?, '', '', '', '', '{}', 1, ?, ?, ?)`,
			fid, eid, severity, e.peteID, e.peteID, remediation); err != nil {
			t.Fatal(err)
		}
	}
	add(own.ID, "critical", "open")
	add(own.ID, "high", "fix_reported")
	add(own.ID, "high", "not_resolved")
	add(own.ID, "low", "resolved")         // closed
	add(own.ID, "medium", "risk_accepted") // closed
	add(foreign.ID, "critical", "open")

	list, err := e.svc.List(t.Context(), e.pete)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if want := (engagements.SeverityCounts{Critical: 1, High: 2}); list[0].OpenFindings != want {
		t.Errorf("open findings = %+v, want %+v", list[0].OpenFindings, want)
	}
	all, err := e.svc.List(t.Context(), e.all)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range all {
		if g.ID == foreign.ID && g.OpenFindings != (engagements.SeverityCounts{Critical: 1}) {
			t.Errorf("foreign open findings = %+v", g.OpenFindings)
		}
	}
}
