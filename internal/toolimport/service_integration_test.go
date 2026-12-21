//go:build integration

package toolimport_test

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/toolimport"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	db       *sql.DB
	rec      audit.Auditor
	findings *findings.Service
	svc      *toolimport.Service
	pete     audit.Actor
	peteSc   policy.InternalScope
	paulSc   policy.InternalScope
	own      id.ID
	nessus   []byte
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	e := &env{db: pool, rec: rec, findings: findings.New(findings.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t)})}
	e.svc = e.service(nil)
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", identity.RolePentester)
	ada := audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	all := scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)
	cl, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(t.Context(), all, ada, clients.ClientInput{Name: "ACME Ltd"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := engagements.New(engagements.Options{DB: pool, Audit: rec}).Create(t.Context(), all, ada, engagements.NewEngagement{
		ClientID: cl.ID, Name: "Network", OwnerID: peteID,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.own = g.ID
	if e.nessus, err = os.ReadFile("testdata/scan.nessus"); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) service(now func() time.Time) *toolimport.Service {
	return toolimport.New(toolimport.Options{DB: e.db, Audit: e.rec, Findings: e.findings, MaxBytes: 1 << 20, Now: now})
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

func (e *env) create(t *testing.T) toolimport.Preview {
	t.Helper()
	p, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, "scan.nessus", bytes.NewReader(e.nessus))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func findingIndex(t *testing.T, p toolimport.Preview, prefix string) int {
	t.Helper()
	for i, f := range p.Findings {
		if strings.HasPrefix(f.Title, prefix) {
			return i
		}
	}
	t.Fatalf("no finding %q in %+v", prefix, p.Findings)
	return -1
}

func hostIndex(t *testing.T, p toolimport.Preview, value string) int {
	t.Helper()
	for i, h := range p.Hosts {
		if h.Value == value {
			return i
		}
	}
	t.Fatalf("no host %q in %+v", value, p.Hosts)
	return -1
}

func (e *env) count(t *testing.T, query string) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), query, e.own).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestImportPreviewAndApply(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	p := e.create(t)
	if p.Tool != toolimport.ToolNessus || p.Filename != "scan.nessus" || p.CreatedBy.Name != "pete" || len(p.Findings) != 3 || len(p.Hosts) != 3 {
		t.Fatalf("preview = %+v", p)
	}
	info, cert, ssh := findingIndex(t, p, "Nessus Scan Information"), findingIndex(t, p, "SSL Certificate"), findingIndex(t, p, "SSH Terrapin")
	if p.Findings[info].Selected || !p.Findings[cert].Selected || !p.Findings[ssh].Selected {
		t.Errorf("selected = %v %v %v", p.Findings[info].Selected, p.Findings[cert].Selected, p.Findings[ssh].Selected)
	}
	if len(p.Findings[cert].Assets) != 2 || p.Findings[cert].Assets[0].Coverage != scope.CoverageNone {
		t.Errorf("certificate assets = %+v", p.Findings[cert].Assets)
	}
	// Nothing of the file but what it yields is stored.
	var content string
	if err := e.db.QueryRowContext(t.Context(), "SELECT content FROM tool_imports WHERE engagement_id = ?", e.own).Scan(&content); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(content, "never-read") {
		t.Error("the scan policy was stored")
	}

	// Another pentester sees nothing.
	if _, err := e.svc.Get(t.Context(), e.paulSc, e.own, p.ID); !errors.Is(err, toolimport.ErrNotFound) {
		t.Errorf("foreign get: %v", err)
	}
	if _, err := e.svc.Create(t.Context(), e.paulSc, e.pete, e.own, "a.xml", bytes.NewReader(e.nessus)); !errors.Is(err, toolimport.ErrNotFound) {
		t.Errorf("foreign create: %v", err)
	}

	// The assets are not in the scope: the warning must be acknowledged with
	// a reason.
	sel := toolimport.Selection{Findings: []int{cert, ssh}}
	_, err := e.svc.Apply(t.Context(), e.peteSc, e.pete, e.own, p.ID, sel)
	var we *findings.WarningsError
	if !errors.As(err, &we) || strings.Join(we.Warnings, ",") != "asset.not_in_scope" {
		t.Fatalf("unacknowledged: %v", err)
	}
	sel.Acknowledge = we.Warnings
	var fe *findings.FieldError
	if _, err := e.svc.Apply(t.Context(), e.peteSc, e.pete, e.own, p.ID, sel); !errors.As(err, &fe) || fe.Field != "reason" {
		t.Fatalf("no reason: %v", err)
	}
	// Bad selections.
	var se *toolimport.SelectionError
	for _, bad := range []toolimport.Selection{
		{},
		{Findings: []int{7}},
		{Findings: []int{cert, cert}},
		{Hosts: []toolimport.HostChoice{{Index: 9}}},
	} {
		if _, err := e.svc.Apply(t.Context(), e.peteSc, e.pete, e.own, p.ID, bad); !errors.As(err, &se) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if n := e.count(t, "SELECT COUNT(*) FROM findings WHERE engagement_id = ?"); n != 0 {
		t.Fatalf("refused applies created %d findings", n)
	}

	// With the hosts in scope, nothing needs acknowledging.
	sel = toolimport.Selection{Findings: []int{cert, ssh}, Hosts: []toolimport.HostChoice{
		{Index: hostIndex(t, p, "192.0.2.20"), InScope: true},
		{Index: hostIndex(t, p, "192.0.2.21"), InScope: true},
		{Index: hostIndex(t, p, "db.example.test"), InScope: false},
	}}
	res, err := e.svc.Apply(t.Context(), e.peteSc, e.pete, e.own, p.ID, sel)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.FindingIDs) != 2 || res.ScopeItemsAdded != 3 {
		t.Fatalf("applied = %+v", res)
	}
	f, err := e.findings.Get(t.Context(), e.peteSc, e.own, res.FindingIDs[1])
	if err != nil {
		t.Fatal(err)
	}
	if f.ImportKey != "nessus:187315" || f.CVSS == nil || f.Status != findings.StatusDraft || len(f.Assets) != 1 || f.Assets[0].Coverage != scope.CoverageIn {
		t.Errorf("imported finding = %+v", f)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM scope_items WHERE engagement_id = ? AND notes LIKE 'Suggested by a Nessus import.'"); n != 3 {
		t.Errorf("scope items = %d", n)
	}
	// The import is gone.
	if _, err := e.svc.Get(t.Context(), e.peteSc, e.own, p.ID); !errors.Is(err, toolimport.ErrNotFound) {
		t.Errorf("get after apply: %v", err)
	}

	// The same file again: the findings and hosts are known.
	p = e.create(t)
	cert = findingIndex(t, p, "SSL Certificate")
	if !p.Findings[cert].Existing || p.Findings[cert].Selected || p.Findings[cert].Assets[0].Coverage != scope.CoverageIn {
		t.Errorf("known finding = %+v", p.Findings[cert])
	}
	if h := p.Hosts[hostIndex(t, p, "db.example.test")]; !h.Exists || h.Coverage != scope.CoverageOut {
		t.Errorf("known host = %+v", h)
	}
	// A host the scope lists cannot be added again.
	_, err = e.svc.Apply(t.Context(), e.peteSc, e.pete, e.own, p.ID, toolimport.Selection{
		Hosts: []toolimport.HostChoice{{Index: hostIndex(t, p, "192.0.2.20"), InScope: true}},
	})
	if !errors.As(err, &se) || se.Field != "hosts[0]" || se.Reason != scope.ReasonDuplicate {
		t.Errorf("duplicate host: %v", err)
	}
	if err := e.svc.Discard(t.Context(), e.peteSc, e.pete, e.own, p.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM tool_imports WHERE engagement_id = ?"); n != 0 {
		t.Errorf("imports after discard = %d", n)
	}
}

func TestImportLimitsAndExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// A refused file stores nothing.
	var fe *toolimport.FileError
	if _, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, "x.xml", strings.NewReader("<nmaprun><host>")); !errors.As(err, &fe) {
		t.Fatalf("truncated file: %v", err)
	}
	if _, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, "../x.xml", bytes.NewReader(e.nessus)); !errors.Is(err, toolimport.ErrFilename) {
		t.Errorf("file name: %v", err)
	}
	for range toolimport.MaxPending {
		e.create(t)
	}
	if _, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, "scan.nessus", bytes.NewReader(e.nessus)); !errors.Is(err, toolimport.ErrTooMany) {
		t.Errorf("over the limit: %v", err)
	}
	list, err := e.svc.List(t.Context(), e.peteSc, e.own)
	if err != nil || len(list) != toolimport.MaxPending {
		t.Fatalf("list = %d %v", len(list), err)
	}
	if _, err := e.svc.List(t.Context(), e.paulSc, e.own); !errors.Is(err, toolimport.ErrNotFound) {
		t.Errorf("foreign list: %v", err)
	}

	// After a day the imports are gone, and the clean-up deletes them.
	later := e.service(func() time.Time { return time.Now().Add(toolimport.TTL + time.Minute) })
	if list, err := later.List(t.Context(), e.peteSc, e.own); err != nil || len(list) != 0 {
		t.Errorf("expired list = %d %v", len(list), err)
	}
	if _, err := later.Get(t.Context(), e.peteSc, e.own, list[0].ID); !errors.Is(err, toolimport.ErrNotFound) {
		t.Errorf("expired get: %v", err)
	}
	if _, err := later.Apply(t.Context(), e.peteSc, e.pete, e.own, list[0].ID, toolimport.Selection{Findings: []int{0}}); !errors.Is(err, toolimport.ErrNotFound) {
		t.Errorf("expired apply: %v", err)
	}
	n, err := later.DeleteExpired(t.Context())
	if err != nil || n < int64(toolimport.MaxPending) {
		t.Errorf("deleted %d %v", n, err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM tool_imports WHERE engagement_id = ?"); n != 0 {
		t.Errorf("imports after the clean-up = %d", n)
	}
}
