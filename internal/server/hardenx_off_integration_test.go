//go:build integration

package server

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/attack"

	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// This file takes one defence out of the application for hardenx_integration_test.go.
// Nothing in the real program can switch a defence off. A removal that finds nothing
// to remove is always an error, never a silent success.

// defence says how one defence is taken out. One of the functions is set.
type defence struct {
	// policy returns what replaces a policy in the route tables, or nil to keep it.
	policy func(policy.Policy) policy.Policy
	// query returns the text that replaces a query, or "" to keep it.
	query func(name, query string) (string, error)
	// options replaces a service with a faulty one.
	options func(*Options)
	// handler returns the application of the stack with a fault around it.
	handler func(*stack, http.Handler) http.Handler
	// server changes a setting of the server.
	server func(*http.Server)
}

const (
	assignmentTable = "engagement_assignments"
	assignmentCheck = "(CAST(? AS UNSIGNED) = 1\n       OR EXISTS ("
	clientCheck     = "e.client_id = ?"
	engagementCheck = "engagement_id = ?"
)

// notAnAssignmentCheck lists the queries that use the assignments for something
// other than the check of the caller's scope.
var notAnAssignmentCheck = map[string]string{
	"AddAssignment":                "writes an assignment",
	"RemoveAssignment":             "removes an assignment",
	"PurgeAssignments":             "removes the assignments of a purged engagement",
	"DeleteUserAssignments":        "removes the assignments of a removed account",
	"CountAssignments":             "counts the team, after the engagement was locked within the scope",
	"ListEngagementTeamRecipients": "finds whom to notify, after the engagement was locked within the scope",
}

var defences = map[string]defence{
	// Every query forgets to look at the assignment.
	"assignment-scope": {query: func(name, query string) (string, error) {
		used := strings.Contains(query, assignmentTable) || strings.Contains(query, assignmentCheck)
		if _, exempt := notAnAssignmentCheck[name]; exempt {
			if !used || strings.Contains(query, assignmentCheck) {
				return "", fmt.Errorf("does not belong in notAnAssignmentCheck")
			}
			return "", nil
		}
		if !used {
			return "", nil
		}
		return replaceOnce(query, assignmentCheck, strings.Replace(assignmentCheck, "(", "(TRUE OR ", 1))
	}},
	// Every query of the portal forgets to look at the client.
	"client-scope": {query: func(name, query string) (string, error) {
		if !strings.HasPrefix(name, "Portal") {
			return "", nil
		}
		return replaceOnce(query, clientCheck, "("+clientCheck+" OR TRUE)")
	}},
	// It takes both queries: without one of them, the other one still holds. A change
	// of a finding is held once more, by GetFinding, which looks at the engagement
	// and at the assignment. So only the deletion shows the loss.
	"finding-in-engagement": {query: func(name, query string) (string, error) {
		if name != "LockFinding" && name != "DeleteFinding" {
			return "", nil
		}
		return replaceOnce(query, engagementCheck, "("+engagementCheck+" OR TRUE)")
	}},
	"admin-only":  {policy: insteadOf(policy.Admin, policy.InternalUser)},
	"token-scope": {policy: insteadOf(policy.InternalWrite, policy.InternalRead)},
	// No policy looks at the pending step. Most routes hold all the same, because
	// policy.InternalScopeFor and policy.PortalScopeFor refuse a partial session
	// again. Only the routes for admins show the loss. No portal route does, so the
	// step on the portal is not proven here.
	"mfa-step": {policy: func(p policy.Policy) policy.Policy {
		if p.Name() == policy.Public.Name() {
			return nil
		}
		return stepBlind{p}
	}},
	// The faults are in hardenx_login_integration_test.go.
	"fresh-session": {options: func(o *Options) { o.Sessions = &cachedSessions{SessionAuthenticator: o.Sessions} }},
	"fresh-token":   {options: func(o *Options) { o.Tokens = &cachedTokens{TokenAdmin: o.Tokens} }},
	"new-session":   {handler: keepSession},
	"same-answer":   {handler: tellAccounts},
	// A limit of 0 is none.
	"time-limits": {server: func(s *http.Server) {
		s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = 0, 0, 0, 0
	}},
}

// insteadOf compares names, because comparing some of the policies panics.
func insteadOf(old, weaker policy.Policy) func(policy.Policy) policy.Policy {
	return func(p policy.Policy) policy.Policy {
		if p.Name() != old.Name() {
			return nil
		}
		return weaker
	}
}

// stepBlind shows a policy a partial session as a full one. The handler still
// sees the partial one.
type stepBlind struct{ policy.Policy }

func (p stepBlind) Decide(r *http.Request) policy.Decision {
	if pr, ok := identity.FromContext(r.Context()); ok && pr.State == identity.StatePartial {
		pr.State, pr.PendingStep = identity.StateFull, identity.StepNone
		r = r.WithContext(identity.WithPrincipal(r.Context(), pr))
	}
	return p.Policy.Decide(r)
}

// replaceOnce replaces the only occurrence of old. The new text must keep the
// placeholders, so that the arguments still fit.
func replaceOnce(query, old, weaker string) (string, error) {
	if n := strings.Count(query, old); n != 1 {
		return "", fmt.Errorf("has the check %q %d times, want once", old, n)
	}
	if i := strings.Index(query, old); i > 0 && !strings.ContainsRune(" (\n", rune(query[i-1])) {
		return "", fmt.Errorf("has the check %q only as a part of a longer name", old)
	}
	return strings.Replace(query, old, weaker, 1), nil
}

// weakened is what a stack is built with to lack one defence. The zero value is
// the complete application.
type weakened struct {
	queries  []attack.Query
	policies map[string]policy.Policy // route to its replacement
	options  func(*Options)
	handler  func(*stack, http.Handler) http.Handler
	server   func(*http.Server)
}

// weakPolicy has a name that shows in Server.Routes.
type weakPolicy struct{ policy.Policy }

const weakPrefix = "weakened "

func (p weakPolicy) Name() string { return weakPrefix + p.Policy.Name() }

// weaken takes d out of the given queries, by name, and of the route tables.
func weaken(d defence, queries map[string]string) (weakened, error) {
	w := weakened{policies: map[string]policy.Policy{}, options: d.options, handler: d.handler, server: d.server}
	if d.query != nil {
		for name, query := range queries {
			q, err := d.query(name, query)
			if err != nil {
				return w, fmt.Errorf("query %s %w", name, err)
			}
			if q != "" {
				w.queries = append(w.queries, attack.Query{Name: name, Old: query, New: q})
			}
		}
	}
	if d.policy != nil {
		for _, table := range []map[string]policy.Policy{internalPolicies, portalPolicies} {
			for route, p := range table {
				if weaker := d.policy(p); weaker != nil {
					w.policies[route] = weakPolicy{weaker}
				}
			}
		}
	}
	if len(w.queries)+len(w.policies) == 0 && w.options == nil && w.handler == nil && w.server == nil {
		return w, fmt.Errorf("there is nothing to weaken")
	}
	return w, nil
}

// during runs build while the route tables are weakened. New copies them into the
// router. Replacing a variable such as policy.Admin would do nothing, because the
// tables were filled when the program started.
func (w weakened) during(build func()) {
	internal, portal := internalPolicies, portalPolicies
	defer func() { internalPolicies, portalPolicies = internal, portal }()
	internalPolicies, portalPolicies = maps.Clone(internal), maps.Clone(portal)
	for route, p := range w.policies {
		if _, ok := internal[route]; ok {
			internalPolicies[route] = p
		} else {
			portalPolicies[route] = p
		}
	}
	build()
}

// inUse checks that a server uses exactly the weakened policies.
func (w weakened) inUse(routes []Route) error {
	n := 0
	for _, r := range routes {
		_, want := w.policies[r.Pattern]
		if got := strings.HasPrefix(r.Policy, weakPrefix); got != want {
			return fmt.Errorf("the server has %s under the policy %q", r.Pattern, r.Policy)
		} else if got {
			n++
		}
	}
	if n != len(w.policies) {
		return fmt.Errorf("the server has %d of %d weakened routes", n, len(w.policies))
	}
	return nil
}

// newWeakStack builds the stack with w, and the server that the program would start.
func newWeakStack(t *testing.T, w weakened, trace *attack.Trace) (*stack, *http.Server) {
	t.Helper()
	// The route tables are shared. No parallel test runs beside a test that is not
	// parallel, and Setenv panics in one that is.
	t.Setenv("PENTMAX_TEST_WEAKENED", "1")
	pool := mysqlServer.AppDB(t)
	if len(w.queries) > 0 {
		pool = attack.ReplaceQueries(t, pool, trace, w.queries...)
	}
	var s *stack
	w.during(func() {
		s = newStackOn(t, pool, func(o *Options) {
			// The attacks sign in more often than one address may.
			o.LoginRate = LoginRate{Limit: 1000, Window: time.Minute}
			if w.options != nil {
				w.options(o)
			}
		})
	})
	if err := w.inUse(s.srv.Routes()); err != nil {
		t.Fatal(err)
	}
	server := s.srv.httpServer()
	if w.handler != nil {
		server.Handler = w.handler(s, server.Handler)
	}
	if w.server != nil {
		w.server(server)
	}
	return s, server
}

var queryNameLine = regexp.MustCompile(`^-- name: (\w+) :\w+\n`)

// storeQueries returns the generated queries by name. It reads the source, because
// the constants are not exported.
func storeQueries(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "db", "store", "*.sql.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no generated queries: %v", err)
	}
	out := map[string]string{}
	for _, f := range files {
		tree, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(tree, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				text, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				if m := queryNameLine.FindStringSubmatch(text); m != nil {
					out[m[1]] = text
				}
			}
			return true
		})
	}
	return out
}
