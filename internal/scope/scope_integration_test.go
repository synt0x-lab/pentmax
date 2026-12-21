//go:build integration

package scope_test

import (
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	svc         *scope.Service
	engagements *engagements.Service
	db          *sql.DB
	ada, pete   audit.Actor
	// all is the admin scope; peteSc and paulSc are pentesters' scopes.
	all, peteSc, paulSc policy.InternalScope
	// own is assigned to Pete (owner); Paul is not on it.
	own id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	e := &env{
		svc:         scope.New(scope.Options{DB: pool, Audit: rec}),
		engagements: engagements.New(engagements.Options{DB: pool, Audit: rec}),
		db:          pool,
	}
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.all = scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)
	c, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: "ACME Ltd"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.engagements.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{ClientID: c.ID, Name: "Web", OwnerID: peteID})
	if err != nil {
		t.Fatal(err)
	}
	e.own = g.ID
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

func TestTeamMaintainsScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// The pentester on the engagement adds, changes and deletes items.
	net, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, scope.Input{Type: "cidr", Value: "10.0.0.5/24", InScope: true, Notes: "office\r\nLAN"})
	if err != nil {
		t.Fatal(err)
	}
	if net.Value != "10.0.0.0/24" || net.Notes != "office\nLAN" || net.Version != 1 || net.Type != scope.TypeCIDR {
		t.Errorf("created %+v", net)
	}
	host, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, scope.Input{Type: "ip", Value: "10.0.0.9", Ports: "22", InScope: false})
	if err != nil {
		t.Fatal(err)
	}

	l, err := e.svc.List(t.Context(), e.peteSc, e.own)
	if err != nil || len(l.Items) != 2 || !l.Items[0].InScope {
		t.Fatalf("list = %+v, %v", l, err)
	}
	if len(l.Warnings) != 1 || l.Warnings[0].Code != scope.WarnExclusion ||
		l.Warnings[0].InScope.ID != net.ID || l.Warnings[0].OutOfScope.ID != host.ID {
		t.Errorf("warnings = %+v", l.Warnings)
	}

	// The same target cannot be added again, in or out of scope.
	if _, err := e.svc.Create(t.Context(), e.all, e.ada, e.own, scope.Input{Type: "cidr", Value: "10.0.0.0/24"}); !errors.Is(err, scope.ErrDuplicate) {
		t.Errorf("duplicate = %v", err)
	}

	host2, err := e.svc.Update(t.Context(), e.peteSc, e.pete, e.own, host.ID, 1, scope.Input{Type: "ip", Value: "10.0.0.9", Ports: "22,3389", InScope: false})
	if err != nil || host2.Version != 2 || host2.Ports != "22,3389" {
		t.Fatalf("update = %+v, %v", host2, err)
	}
	if _, err := e.svc.Update(t.Context(), e.peteSc, e.pete, e.own, host.ID, 1, scope.Input{Type: "ip", Value: "10.0.0.8"}); !errors.Is(err, scope.ErrVersionMismatch) {
		t.Errorf("stale update = %v", err)
	}
	if same, err := e.svc.Update(t.Context(), e.peteSc, e.pete, e.own, host.ID, 2, scope.Input{Type: "IP", Value: " 10.0.0.9", Ports: "3389, 22"}); err != nil || same.Version != 2 {
		t.Errorf("unchanged update = %+v, %v", same, err)
	}
	// Changing an item into another item's target is a duplicate.
	if _, err := e.svc.Update(t.Context(), e.peteSc, e.pete, e.own, host.ID, 2, scope.Input{Type: "cidr", Value: "10.0.0.0/24"}); !errors.Is(err, scope.ErrDuplicate) {
		t.Errorf("update to duplicate = %v", err)
	}
	if err := e.svc.Delete(t.Context(), e.peteSc, e.pete, e.own, host.ID, 1); !errors.Is(err, scope.ErrVersionMismatch) {
		t.Errorf("stale delete = %v", err)
	}
	if err := e.svc.Delete(t.Context(), e.peteSc, e.pete, e.own, host.ID, 2); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.svc.List(t.Context(), e.all, e.own); len(l.Items) != 1 || len(l.Warnings) != 0 {
		t.Errorf("after delete: %+v", l)
	}

	// Deleting the engagement deletes its scope and says so in the audit.
	g, _ := e.engagements.Get(t.Context(), e.all, e.own)
	if err := e.engagements.Delete(t.Context(), e.all, e.ada, e.own, g.Version); err != nil {
		t.Fatal(err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementDelete, audit.OutcomeSuccess); !ok || ev.Details["scope_items_deleted"] != "1" {
		t.Errorf("engagement delete event = %+v", ev)
	}
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM scope_items WHERE engagement_id = ?`, e.own).Scan(&n); err != nil || n != 0 {
		t.Errorf("scope items left = %d, %v", n, err)
	}
}

// TestForeignEngagementScopeIsMissing: a pentester not on the engagement
// can neither read nor change its scope, and learns nothing about it.
func TestForeignEngagementScopeIsMissing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	it, err := e.svc.Create(t.Context(), e.all, e.ada, e.own, scope.Input{Type: "domain", Value: "example.com", InScope: true})
	if err != nil {
		t.Fatal(err)
	}
	missing, _ := id.New()
	for _, eid := range []id.ID{e.own, missing} {
		if _, err := e.svc.List(t.Context(), e.paulSc, eid); !errors.Is(err, scope.ErrNotFound) {
			t.Errorf("list %s = %v", eid, err)
		}
		if _, err := e.svc.Create(t.Context(), e.paulSc, e.pete, eid, scope.Input{Type: "domain", Value: "evil.example", InScope: true}); !errors.Is(err, scope.ErrNotFound) {
			t.Errorf("create %s = %v", eid, err)
		}
		if _, err := e.svc.Update(t.Context(), e.paulSc, e.pete, eid, it.ID, 1, scope.Input{Type: "domain", Value: "x.example"}); !errors.Is(err, scope.ErrNotFound) {
			t.Errorf("update %s = %v", eid, err)
		}
		if err := e.svc.Delete(t.Context(), e.paulSc, e.pete, eid, it.ID, 1); !errors.Is(err, scope.ErrNotFound) {
			t.Errorf("delete %s = %v", eid, err)
		}
		// Even an invalid file answers "not found" first.
		if _, err := e.svc.Import(t.Context(), e.paulSc, e.pete, eid, "garbage", false); !errors.Is(err, scope.ErrNotFound) {
			t.Errorf("import %s = %v", eid, err)
		}
	}
	// An item of another engagement cannot be reached through this one.
	other, err := e.engagements.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{ClientID: mustClient(t, e), Name: "Other", OwnerID: e.ada.UserID})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(t.Context(), e.all, e.ada, other.ID, it.ID, 1); !errors.Is(err, scope.ErrNotFound) {
		t.Errorf("item through another engagement = %v", err)
	}
	if l, _ := e.svc.List(t.Context(), e.all, e.own); len(l.Items) != 1 || l.Items[0].Value != "example.com" {
		t.Errorf("scope changed: %+v", l)
	}
}

func mustClient(t *testing.T, e *env) id.ID {
	t.Helper()
	g, err := e.engagements.Get(t.Context(), e.all, e.own)
	if err != nil {
		t.Fatal(err)
	}
	return g.Client.ID
}

func TestImportIsAllOrNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	if _, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, scope.Input{Type: "domain", Value: "example.com", InScope: true}); err != nil {
		t.Fatal(err)
	}
	file := "type,value,in_scope,ports,notes\n" +
		"cidr,10.0.0.0/24,yes,,\n" +
		"ip,10.0.0.5,no,22,jump host\n" +
		"domain,EXAMPLE.com,yes,,\n" + // already in scope
		"url,ftp://x,yes,,\n" // invalid
	_, err := e.svc.Import(t.Context(), e.peteSc, e.pete, e.own, file, false)
	var ie *scope.ImportError
	if !errors.As(err, &ie) || len(ie.Rows) != 1 || ie.Rows[0].Row != 5 {
		t.Fatalf("parse errors first: %v %+v", err, ie)
	}
	// Without the invalid line, the duplicate is reported; still nothing stored.
	file = strings.TrimSuffix(file, "url,ftp://x,yes,,\n")
	_, err = e.svc.Import(t.Context(), e.peteSc, e.pete, e.own, file, false)
	if !errors.As(err, &ie) || len(ie.Rows) != 1 || ie.Rows[0].Row != 4 || ie.Rows[0].Reason != scope.ReasonDuplicate {
		t.Fatalf("duplicate: %v %+v", err, ie)
	}
	if l, _ := e.svc.List(t.Context(), e.all, e.own); len(l.Items) != 1 {
		t.Fatalf("a refused import stored items: %+v", l.Items)
	}

	file = strings.TrimSuffix(file, "domain,EXAMPLE.com,yes,,\n")
	preview, err := e.svc.Import(t.Context(), e.peteSc, e.pete, e.own, file, true)
	if err != nil || preview.Applied || len(preview.Rows) != 2 || len(preview.Warnings) != 1 || preview.Warnings[0].OutOfScope.Row != 3 {
		t.Fatalf("dry run = %+v, %v", preview, err)
	}
	if l, _ := e.svc.List(t.Context(), e.all, e.own); len(l.Items) != 1 {
		t.Fatalf("a dry run stored items: %+v", l.Items)
	}
	res, err := e.svc.Import(t.Context(), e.peteSc, e.pete, e.own, file, false)
	if err != nil || !res.Applied {
		t.Fatalf("import = %+v, %v", res, err)
	}
	l, _ := e.svc.List(t.Context(), e.all, e.own)
	if len(l.Items) != 3 || len(l.Warnings) != 1 {
		t.Fatalf("after import: %+v", l)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionScopeImport, audit.OutcomeSuccess)
	if !ok || ev.Details["added"] != "2" || ev.Details["in_scope"] != "1" || ev.Details["out_of_scope"] != "1" || ev.ActorID != e.pete.UserID {
		t.Errorf("import event = %+v", ev)
	}
}

// TestConcurrentCreatesKeepOneTarget: the unique key decides.
func TestConcurrentCreatesKeepOneTarget(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for range 6 {
		wg.Go(func() {
			_, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, scope.Input{Type: "ip", Value: "192.0.2.1", InScope: true})
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, scope.ErrDuplicate):
			t.Error(err)
		}
	}
	if ok != 1 {
		t.Errorf("%d creates succeeded, want 1", ok)
	}
}

// TestAuditHoldsNoTargets: scope events carry IDs, types and counts only.
func TestAuditHoldsNoTargets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	secrets := []string{"secret-host.example", "203.0.113.77", "do not scan the payroll box"}
	it, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, scope.Input{Type: "domain", Value: secrets[0], InScope: true, Notes: secrets[2]})
	if err != nil {
		t.Fatal(err)
	}
	it, err = e.svc.Update(t.Context(), e.peteSc, e.pete, e.own, it.ID, it.Version, scope.Input{Type: "ip", Value: secrets[1], InScope: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Import(t.Context(), e.peteSc, e.pete, e.own, "type,value,in_scope,notes\ndomain,"+secrets[0]+",yes,"+secrets[2]+"\n", false); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(t.Context(), e.peteSc, e.pete, e.own, it.ID, it.Version); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, ev := range audittest.Events(t, e.db) {
		if !strings.HasPrefix(ev.Action, "scope.") {
			continue
		}
		seen++
		if ev.TargetID != e.own {
			t.Errorf("%s: target %s", ev.Action, ev.TargetID)
		}
		for k, v := range ev.Details {
			for _, s := range secrets {
				if strings.Contains(v, s) {
					t.Errorf("%s: detail %s holds a target or note", ev.Action, k)
				}
			}
		}
	}
	if seen != 4 {
		t.Errorf("scope events = %d, want 4", seen)
	}
	audittest.Verify(t, e.db)
}
