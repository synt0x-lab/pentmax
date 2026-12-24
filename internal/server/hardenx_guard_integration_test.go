//go:build integration

package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// These tests check that hardenx_off_integration_test.go fails when it no longer
// finds what it should take out. Otherwise a proof could be about nothing.

func wantError(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("error = %v, want one with %q", err, text)
	}
}

func query(name, sql string) string { return "-- name: " + name + " :one\n" + sql }

func TestHardenxRemovalFindsNothing(t *testing.T) {
	t.Parallel()
	stored := storeQueries(t)
	// with is the real queries with one more, or with another text for one.
	with := func(name, sql string) map[string]string {
		m := maps.Clone(stored)
		m[name] = query(name, sql)
		return m
	}
	without := maps.Clone(stored)
	delete(without, "LockFinding")
	const scoped = "SELECT 1 FROM engagements e WHERE " + assignmentCheck + "SELECT 1 FROM " + assignmentTable + " a))"

	for _, tt := range []struct {
		name, defence string
		queries       map[string]string
		mustRun       []string
		want          string
	}{
		{"check is gone", "client-scope", with("PortalGetEngagement", "SELECT 1"), []string{"PortalLockVaultEntry"}, "query PortalGetEngagement has the check"},
		{"check is there twice", "client-scope", with("PortalGetEngagement", clientCheck+" AND "+clientCheck), []string{"PortalLockVaultEntry"}, "2 times, want once"},
		{"check is part of a name", "finding-in-engagement", with("LockFinding", "SELECT 1 WHERE f.engagement_id = ?"), []string{"LockFinding"}, "part of a longer name"},
		{"query is gone", "finding-in-engagement", without, []string{"LockFinding", "DeleteFinding"}, "there is no query LockFinding"},
		{"no query must run", "client-scope", stored, nil, "no query is named"},
		{"another form of the assignment check", "assignment-scope", with("NewQuery", "SELECT 1 FROM "+assignmentTable+" WHERE user_id = ?"), []string{"GetFinding"}, "query NewQuery has the check"},
		{"exempt query checks the assignment", "assignment-scope", with("CountAssignments", scoped), []string{"GetFinding"}, "query CountAssignments does not belong"},
		{"exempt query no longer uses the table", "assignment-scope", with("CountAssignments", "SELECT 1"), []string{"GetFinding"}, "query CountAssignments does not belong"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := weaken(defences[tt.defence], tt.queries, tt.mustRun)
			wantError(t, err, tt.want)
		})
	}

	t.Run("no policy matches", func(t *testing.T) {
		t.Parallel()
		_, err := weaken(defence{policy: insteadOf(weakPolicy{policy.Admin}, policy.InternalUser)}, nil, nil)
		wantError(t, err, "nothing to weaken")
	})
	t.Run("exempt query is gone", func(t *testing.T) {
		t.Parallel()
		for name, reason := range notAnAssignmentCheck {
			if stored[name] == "" || reason == "" {
				t.Errorf("notAnAssignmentCheck has %s, but there is no such query or no reason", name)
			}
		}
	})
}

// TestHardenxRemovalIsNotWider: some queries have a second condition of the same
// form, which is no check of a permission and must stay.
func TestHardenxRemovalIsNotWider(t *testing.T) {
	t.Parallel()
	stored := storeQueries(t)
	w, err := weaken(defences["assignment-scope"], stored, []string{"ListSarifFindings"})
	if err != nil {
		t.Fatal(err)
	}
	got := w.queries[stored["ListSarifFindings"]]
	if !strings.Contains(got, "AND (CAST(? AS UNSIGNED) = 1 OR f.status = 'final')") {
		t.Errorf("the choice of drafts is weakened too:\n%s", got)
	}
	for old, weaker := range w.queries {
		if strings.Count(old, "?") != strings.Count(weaker, "?") {
			t.Errorf("the weakened query has other placeholders:\n%s", weaker)
		}
	}
}

func TestHardenxWithoutProof(t *testing.T) {
	t.Parallel()
	routes := []string{"GET /a", "GET /b", "GET /c"}
	proofs := map[string][]string{"admin-only @ GET /a": nil}
	reasons := map[string]string{"GET /a": "proven all the same", "GET /b": "", "GET /gone": "no such route"}
	if got, want := withoutProof(routes, proofs, reasons), []string{"GET /a", "GET /b", "GET /gone", "GET /c"}; !slices.Equal(got, want) {
		t.Errorf("withoutProof = %v, want %v", got, want)
	}
	if got := withoutProof(routes[:2], proofs, map[string]string{"GET /b": "a reason"}); len(got) > 0 {
		t.Errorf("withoutProof = %v, want none", got)
	}
}

// TestHardenxPoliciesInUse is not parallel, because it weakens the route tables.
func TestHardenxPoliciesInUse(t *testing.T) {
	routes := func() []Route { return New(config.Default().Server, slog.New(slog.DiscardHandler), Options{}).Routes() }
	w, err := weaken(defences["admin-only"], nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Replacing the variable looks right and does nothing.
	admin := policy.Admin
	func() {
		defer func() { policy.Admin = admin }()
		policy.Admin = weakPolicy{policy.InternalUser}
		wantError(t, w.inUse(routes()), `under the policy "admin"`)
	}()

	var weak []Route
	w.during(func() { weak = routes() })
	if err := w.inUse(weak); err != nil {
		t.Error(err)
	}
	wantError(t, weakened{}.inUse(weak), weakPrefix)
	wantError(t, w.inUse(nil), fmt.Sprintf("0 of %d", len(w.policies)))

	// The tables are the old ones again, also after a panic.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("during hides a panic")
			}
		}()
		w.during(func() { panic("while the tables are weakened") })
	}()
	if err := (weakened{}).inUse(routes()); err != nil {
		t.Errorf("the route tables were not put back: %v", err)
	}
}

func TestHardenxIsNeverParallel(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("a parallel test can weaken the shared route tables")
		}
	}()
	newWeakStack(t, weakened{})
}

func TestHardenxQueryNeverRan(t *testing.T) {
	t.Parallel()
	old := query("Sent", "SELECT 1")
	rw := &rewriter{queries: map[string]string{old: "SELECT 2"}, ran: map[string]bool{}}
	if got := rw.text(old); got != "SELECT 2" {
		t.Errorf("text = %q", got)
	}
	if got := rw.text("SELECT 3"); got != "SELECT 3" {
		t.Errorf("text = %q", got)
	}
	if got := rw.missed([]string{"Sent", "NeverSent"}); !slices.Equal(got, []string{"NeverSent"}) {
		t.Errorf("missed = %v", got)
	}
}

// poorConnector gives connections without the optional interfaces.
type poorConnector struct{}

type poorConn struct{ driver.Conn }

func (poorConnector) Connect(context.Context) (driver.Conn, error) { return poorConn{}, nil }
func (poorConnector) Driver() driver.Driver                        { return nil }
func (poorConn) Close() error                                      { return nil }

func TestHardenxPoorDriver(t *testing.T) {
	t.Parallel()
	pool := sql.OpenDB(poorConnector{})
	t.Cleanup(func() { _ = pool.Close() })
	_, err := connector{&rewriter{}, pool}.Connect(t.Context())
	wantError(t, err, "lacks an interface")
}

func TestHardenxRouteLists(t *testing.T) {
	t.Parallel()
	routes := []Route{{Pattern: "GET /a"}, {Pattern: "GET /b"}, {Pattern: "GET /c"}}
	got, err := underAttack(routes, map[string]leftOut{"one": {"a reason", []string{"GET /a"}}, "two": {"a reason", []string{"GET /c"}}})
	if err != nil || !slices.Equal(got, []string{"GET /b"}) {
		t.Errorf("underAttack = %v, %v", got, err)
	}
	_, err = underAttack(routes, map[string]leftOut{"one": {"a reason", []string{"GET /gone"}}})
	wantError(t, err, `"GET /gone" under "one"`)
	_, err = underAttack(routes, map[string]leftOut{"one": {"a reason", []string{"GET /a"}}, "two": {"a reason", []string{"GET /a"}}})
	wantError(t, err, `"GET /a" under "two"`)
	_, err = underAttack(routes, map[string]leftOut{"one": {"", []string{"GET /a"}}})
	wantError(t, err, `no reason for "one"`)
}

func TestHardenxOptions(t *testing.T) {
	t.Parallel()
	type options struct {
		Service fmt.Stringer
		Limit   int
	}
	service, reasons := &strings.Builder{}, map[string]string{"Limit": "the default"}
	if err := checkOptions(options{Service: service}, reasons); err != nil {
		t.Error(err)
	}
	for _, tt := range []struct {
		name    string
		opts    options
		reasons map[string]string
		want    string
	}{
		{"no service", options{}, reasons, "no Service"},
		{"no service, with a reason", options{}, map[string]string{"Limit": "the default", "Service": "not now"}, "no Service"},
		{"nil pointer as a service", options{Service: (*strings.Builder)(nil)}, reasons, "no Service"},
		{"no reason", options{Service: service}, nil, "leaves Limit empty"},
		{"reason for a field that is set", options{Service: service, Limit: 1}, reasons, "notSet has Limit, but the stack sets it"},
		{"reason for no field", options{Service: service}, map[string]string{"Limit": "the default", "Old": "gone"}, "no such field"},
	} {
		wantError(t, checkOptions(tt.opts, tt.reasons), tt.want)
	}
}
