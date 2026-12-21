//go:build integration

package lifecycle_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/roe"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/storage/storagetest"
)

var (
	mysqlServer *dbtest.Server
	// s3Server serves the retention purge test on the S3 backend
	// (purged data is gone from both backends).
	s3Server *storagetest.Server
)

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	srv, err := storagetest.Start(ctx)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "storagetest: starting S3 gateway: %v\n", err)
		os.Exit(1)
	}
	s3Server = srv
	code := dbtest.Main(m, &mysqlServer)
	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Minute)
	_ = srv.Terminate(stopCtx)
	stopCancel()
	os.Exit(code)
}

// clock is a settable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

type env struct {
	svc         *lifecycle.Service
	engagements *engagements.Service
	clients     *clients.Service
	scope       *scope.Service
	rules       *roe.Service
	findings    *findings.Service
	files       *attachments.Service
	backend     storage.Backend
	db          *sql.DB
	clock       *clock
	ada, pete   audit.Actor
	paul        audit.Actor
	// all is the admin scope; peteSc and paulSc are pentesters' scopes.
	all, peteSc, paulSc policy.InternalScope
	// own is assigned to Pete (owner); Paul is not on it.
	own    id.ID
	client id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	backend, err := storage.OpenVolume(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	return newEnvOn(t, backend)
}

// newEnvOn is newEnv with the given storage backend.
func newEnvOn(t *testing.T, backend storage.Backend) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	keys, err := storage.NewKeyring(k)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	files := attachments.New(attachments.Options{DB: pool, Audit: rec, Keys: keys, Backend: backend, MaxBytes: 1 << 20})
	e := &env{
		engagements: engagements.New(engagements.Options{DB: pool, Audit: rec, Blobs: files}),
		clients:     clients.New(clients.Options{DB: pool, Audit: rec}),
		scope:       scope.New(scope.Options{DB: pool, Audit: rec}),
		files:       files,
		backend:     backend,
		db:          pool,
		clock:       c,
	}
	e.rules = roe.New(roe.Options{DB: pool, Audit: rec, Blobs: e.files, Now: c.now})
	e.findings = findings.New(findings.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t), Now: c.now})
	e.svc = lifecycle.New(lifecycle.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t), Blobs: e.files, Now: c.now})
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.paul = audit.Actor{UserID: paulID, Source: audit.SourceHTTP, ClientIP: "198.51.100.9"}
	e.all = scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)
	cl, err := e.clients.Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: "ACME Ltd"})
	if err != nil {
		t.Fatal(err)
	}
	e.client = cl.ID
	g, err := e.engagements.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{
		ClientID: cl.ID, Name: "Web", Description: "Internal app", OwnerID: peteID,
	})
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

// get reads the engagement as the admin.
func (e *env) get(t *testing.T) engagements.Engagement {
	t.Helper()
	g, err := e.engagements.Get(t.Context(), e.all, e.own)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// move transitions the engagement as Pete from its current version.
func (e *env) move(t *testing.T, to lifecycle.State, ack []string, reason string) error {
	t.Helper()
	return e.svc.Transition(t.Context(), e.peteSc, e.pete, e.own, e.get(t).Version,
		lifecycle.TransitionInput{To: string(to), Acknowledge: ack, Reason: reason})
}

func wantWarnings(t *testing.T, err error, want ...string) {
	t.Helper()
	var we *lifecycle.WarningsError
	if !errors.As(err, &we) || strings.Join(we.Warnings, ",") != strings.Join(want, ",") {
		t.Fatalf("error = %v, want warnings %v", err, want)
	}
}

func TestTransitionsWithAcknowledgedWarnings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	g := e.get(t)
	if g.State != lifecycle.Draft || g.StateChangedAt != nil || strings.Join(states(g.Transitions), ",") != "scoping,cancelled" {
		t.Fatalf("new engagement = %+v", g.Summary)
	}
	if err := e.move(t, lifecycle.Scoping, nil, ""); err != nil {
		t.Fatal(err)
	}
	if g := e.get(t); g.State != lifecycle.Scoping || g.Version != 2 || g.StateChangedAt == nil {
		t.Fatalf("after scoping = %+v", g.Summary)
	}

	// Ready without scope and windows: warnings; nothing changes.
	wantWarnings(t, e.move(t, lifecycle.Ready, nil, ""), lifecycle.WarnScopeEmpty, lifecycle.WarnTestingWindowMissing)
	// A blanket acknowledgement (one code too many) is no acknowledgement.
	wantWarnings(t, e.move(t, lifecycle.Ready, []string{lifecycle.WarnScopeEmpty, lifecycle.WarnTestingWindowMissing, lifecycle.WarnAuthorizationMissing}, "x"),
		lifecycle.WarnScopeEmpty, lifecycle.WarnTestingWindowMissing)
	// Exact codes without a reason.
	var fe *lifecycle.FieldError
	if err := e.move(t, lifecycle.Ready, []string{lifecycle.WarnTestingWindowMissing, lifecycle.WarnScopeEmpty}, "  "); !errors.As(err, &fe) || fe.Field != "reason" {
		t.Fatalf("acknowledged without reason: %v", err)
	}
	if g := e.get(t); g.State != lifecycle.Scoping || g.Version != 2 {
		t.Fatalf("refused transitions changed the engagement: %+v", g.Summary)
	}
	const reason = "Client sends the scope list on Monday"
	if err := e.move(t, lifecycle.Ready, []string{lifecycle.WarnTestingWindowMissing, lifecycle.WarnScopeEmpty}, reason); err != nil {
		t.Fatal(err)
	}

	// The audit event carries a MAC of the reason, never the reason.
	ev, ok := audittest.Find(t, e.db, audit.ActionEngagementTransition, audit.OutcomeSuccess)
	if !ok || ev.Details["from"] != "scoping" || ev.Details["to"] != "ready" ||
		ev.Details["warnings"] != "scope.empty,testing_window.missing" || ev.TargetID != e.own {
		t.Fatalf("transition event = %+v", ev)
	}
	if !audittest.Keyring(t).CheckDetailMAC(ev.Details["reason_key_id"], lifecycle.ReasonMACPurpose, []byte(reason), ev.Details["reason_mac"]) {
		t.Error("the reason's MAC does not check")
	}
	for _, x := range audittest.Events(t, e.db) {
		for _, v := range x.Details {
			if strings.Contains(v, "Monday") {
				t.Errorf("%s carries the reason", x.Action)
			}
		}
	}

	// Testing with every record in place and inside a window: no warnings.
	start := e.clock.now().Add(-time.Hour)
	if _, err := e.rules.CreateWindow(ctx, e.peteSc, e.pete, e.own, roe.WindowInput{StartsAt: start, EndsAt: start.Add(8 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	until := e.clock.now().Add(24 * time.Hour)
	if _, err := e.rules.CreateAuthorization(ctx, e.peteSc, e.pete, e.own, roe.AuthorizationInput{
		Type: "email", GrantedBy: "Jane", GrantedAt: e.clock.now().Add(-48 * time.Hour), ValidUntil: &until,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.rules.CreateContact(ctx, e.peteSc, e.pete, e.own, roe.ContactInput{Name: "SOC", Phone: "112"}); err != nil {
		t.Fatal(err)
	}
	if err := e.move(t, lifecycle.Testing, nil, ""); err != nil {
		t.Fatal(err)
	}
	// Re-opening testing two days later: authorization expired, outside
	// the window.
	if err := e.move(t, lifecycle.Reporting, nil, ""); err != nil {
		t.Fatal(err)
	}
	e.clock.mu.Lock()
	e.clock.t = e.clock.t.Add(48 * time.Hour)
	e.clock.mu.Unlock()
	wantWarnings(t, e.move(t, lifecycle.Testing, nil, ""), lifecycle.WarnAuthorizationExpired, lifecycle.WarnTestingWindowOutside)

	// Not an edge; stale version; Delivered raises report.final_missing.
	if err := e.move(t, lifecycle.Closed, nil, ""); !errors.Is(err, lifecycle.ErrInvalidTransition) {
		t.Errorf("reporting → closed: %v", err)
	}
	if err := e.svc.Transition(ctx, e.peteSc, e.pete, e.own, 1, lifecycle.TransitionInput{To: "delivered"}); !errors.Is(err, lifecycle.ErrVersionMismatch) {
		t.Errorf("stale transition: %v", err)
	}
	wantWarnings(t, e.move(t, lifecycle.Delivered, nil, ""), lifecycle.WarnReportFinalMissing)
	if err := e.move(t, lifecycle.Delivered, []string{lifecycle.WarnReportFinalMissing}, "Report sent as a draft PDF by e-mail"); err != nil {
		t.Fatal(err)
	}
	if err := e.move(t, "nonsense", nil, ""); !errors.As(err, &fe) || fe.Reason != lifecycle.ReasonUnknownState {
		t.Errorf("unknown state: %v", err)
	}

	// The timeline, newest first, with the reasons.
	tl, err := e.svc.Timeline(ctx, e.peteSc, e.own)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range tl {
		got = append(got, string(x.From)+">"+string(x.To))
	}
	if strings.Join(got, " ") != "reporting>delivered testing>reporting ready>testing scoping>ready draft>scoping" {
		t.Errorf("timeline = %v", got)
	}
	if tl[3].Reason != reason || strings.Join(tl[3].Warnings, ",") != "scope.empty,testing_window.missing" ||
		tl[3].Actor.ID != e.pete.UserID || tl[3].Actor.Name != "pete" || tl[4].Warnings != nil {
		t.Errorf("timeline events = %+v / %+v", tl[3], tl[4])
	}
	audittest.Verify(t, e.db)
}

func TestLifecycleOfForeignEngagementsDoesNotExist(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	missing, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, eid := range []id.ID{e.own, missing} {
		if err := e.svc.Transition(ctx, e.paulSc, e.paul, eid, 1, lifecycle.TransitionInput{To: "scoping"}); !errors.Is(err, lifecycle.ErrNotFound) {
			t.Errorf("transition of %s: %v", eid, err)
		}
		if _, err := e.svc.Timeline(ctx, e.paulSc, eid); !errors.Is(err, lifecycle.ErrNotFound) {
			t.Errorf("timeline of %s: %v", eid, err)
		}
		if err := e.svc.Purge(ctx, e.paulSc, e.paul, eid, 1, "Web"); !errors.Is(err, lifecycle.ErrNotFound) {
			t.Errorf("purge of %s: %v", eid, err)
		}
	}
	if g := e.get(t); g.State != lifecycle.Draft || g.Version != 1 {
		t.Errorf("engagement changed: %+v", g.Summary)
	}
}

// TestDraftDeletionRemovesItsBlobs: deleting a draft removes its stored
// files right after the commit, not only by the orphan sweeper.
func TestDraftDeletionRemovesItsBlobs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.files.Upload(t.Context(), e.peteSc, e.pete, e.own, attachments.EngagementFiles(), "nmap.xml", 3, strings.NewReader("<x>")); err != nil {
		t.Fatal(err)
	}
	if n := countBlobs(t, e.backend); n != 1 {
		t.Fatalf("%d blobs before the deletion", n)
	}
	if err := e.engagements.Delete(t.Context(), e.all, e.ada, e.own, e.get(t).Version); err != nil {
		t.Fatal(err)
	}
	if n := countBlobs(t, e.backend); n != 0 {
		t.Errorf("%d blobs after the deletion", n)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementDelete, audit.OutcomeSuccess); !ok || ev.Details["files_deleted"] != "1" {
		t.Errorf("delete event = %+v", ev)
	}
}

// cancelAt cancels engagement eid at the given time, as the admin.
func (e *env) cancelAt(t *testing.T, eid id.ID, at time.Time) {
	t.Helper()
	e.clock.mu.Lock()
	saved := e.clock.t
	e.clock.t = at
	e.clock.mu.Unlock()
	defer func() {
		e.clock.mu.Lock()
		e.clock.t = saved
		e.clock.mu.Unlock()
	}()
	g, err := e.engagements.Get(t.Context(), e.all, eid)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Transition(t.Context(), e.all, e.ada, eid, g.Version, lifecycle.TransitionInput{To: "cancelled"}); err != nil {
		t.Fatal(err)
	}
}

func (e *env) setNow(at time.Time) {
	e.clock.mu.Lock()
	e.clock.t = at
	e.clock.mu.Unlock()
}

// TestRetentionPurge: a cancelled engagement is purged when its retention
// period ends, by nobody, with a report; before that, in a dry run and with
// retention 0 nothing happens. On both storage backends.
func TestRetentionPurge(t *testing.T) {
	t.Parallel()
	for _, backend := range []string{"volume", "s3"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			var e *env
			if backend == "s3" {
				b, err := storage.OpenS3(s3Server.Config())
				if err != nil {
					t.Fatal(err)
				}
				e = newEnvOn(t, b)
			} else {
				e = newEnv(t)
			}
			testRetentionPurge(t, e)
		})
	}
}

func testRetentionPurge(t *testing.T, e *env) {
	ctx := t.Context()
	const days = 10
	if _, err := e.files.Upload(ctx, e.peteSc, e.pete, e.own, attachments.EngagementFiles(), "nmap.xml", 3, strings.NewReader("<x>")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.findings.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "XSS", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	cancelled := e.clock.now()
	e.cancelAt(t, e.own, cancelled)
	// A second engagement, still testing: never a candidate.
	live, err := e.engagements.Create(ctx, e.all, e.ada, engagements.NewEngagement{ClientID: e.client, Name: "Live", OwnerID: e.pete.UserID})
	if err != nil {
		t.Fatal(err)
	}

	// One second before the end: upcoming, not due; nothing is purged.
	e.setNow(cancelled.Add(days*24*time.Hour - time.Second))
	plan, err := e.svc.Plan(ctx, days)
	if err != nil || len(plan) != 1 || plan[0].ID != e.own || plan[0].Due(e.clock.now()) ||
		!plan[0].DueAt.Equal(cancelled.Add(days*24*time.Hour)) || plan[0].Name != "Web" || plan[0].Client != "ACME Ltd" {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	if n, err := e.svc.PurgeDue(ctx, days, false); n != 0 || err != nil {
		t.Fatalf("before the end: purged %d, %v", n, err)
	}

	// At the end: due. A dry run and retention 0 purge nothing.
	e.setNow(cancelled.Add(days * 24 * time.Hour))
	if plan, _ := e.svc.Plan(ctx, days); len(plan) != 1 || !plan[0].Due(e.clock.now()) {
		t.Fatalf("plan at the end = %+v", plan)
	}
	if n, err := e.svc.PurgeDue(ctx, days, true); n != 1 || err != nil {
		t.Fatalf("dry run: %d, %v", n, err)
	}
	if n, err := e.svc.PurgeDue(ctx, 0, false); n != 0 || err != nil {
		t.Fatalf("retention 0: %d, %v", n, err)
	}
	if plan, err := e.svc.Plan(ctx, 0); plan != nil || err != nil {
		t.Fatalf("plan with retention 0 = %+v, %v", plan, err)
	}
	if g := e.get(t); g.State != lifecycle.Cancelled || countBlobs(t, e.backend) != 1 {
		t.Fatalf("dry run changed something: %s, %d blobs", g.State, countBlobs(t, e.backend))
	}

	// The real run purges it: no user, a retention report, no blobs.
	if n, err := e.svc.PurgeDue(ctx, days, false); n != 1 || err != nil {
		t.Fatalf("purge: %d, %v", n, err)
	}
	g := e.get(t)
	r := g.Purged.Report
	if g.State != lifecycle.Purged || !g.Purged.By.ID.IsZero() || r.Mode != lifecycle.PurgeRetention ||
		r.RetentionDays != days || r.Files != 1 || r.Deleted["findings"] != 1 || r.Blobs == nil || r.Blobs.Removed != 1 || r.Blobs.Failed != 0 {
		t.Fatalf("tombstone = %+v, report %+v", g.Purged, r)
	}
	if n := countBlobs(t, e.backend); n != 0 {
		t.Errorf("%d blobs after the retention purge", n)
	}
	for _, table := range engagementBoundTables(t, e.db) {
		var n int
		if err := e.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM `"+table+"` WHERE engagement_id = ?", e.own).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows left, %v", table, n, err)
		}
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeSuccess)
	if !ok || !ev.ActorID.IsZero() || ev.Source != audit.SourceJob || ev.Details["mode"] != lifecycle.PurgeRetention ||
		ev.Details["retention_days"] != "10" || ev.Details["files_deleted"] != "1" || ev.Details["from"] != "cancelled" {
		t.Errorf("purge event = %+v", ev)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurgeFiles, audit.OutcomeSuccess); !ok || ev.Details["removed"] != "1" || !ev.ActorID.IsZero() {
		t.Errorf("purge files event = %+v", ev)
	}

	// The tombstone list shows it; the next run finds nothing; the live
	// engagement is untouched.
	ts, err := e.svc.Tombstones(ctx)
	if err != nil || len(ts) != 1 || ts[0].ID != e.own || !ts[0].By.ID.IsZero() ||
		ts[0].Report.Mode != lifecycle.PurgeRetention || ts[0].Client != "ACME Ltd" {
		t.Errorf("tombstones = %+v, %v", ts, err)
	}
	if n, err := e.svc.PurgeDue(ctx, days, false); n != 0 || err != nil {
		t.Errorf("second run: %d, %v", n, err)
	}
	if g, err := e.engagements.Get(ctx, e.all, live.ID); err != nil || g.State != lifecycle.Draft {
		t.Errorf("live engagement = %+v, %v", g.Summary, err)
	}
	audittest.Verify(t, e.db)
}

// TestRetentionPurgeIsBounded: one run purges at most MaxPurgesPerRun, the
// oldest first; the rest waits for the next run.
func TestRetentionPurgeIsBounded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	start := e.clock.now()
	var ids []id.ID
	for i := range lifecycle.MaxPurgesPerRun + 1 {
		g, err := e.engagements.Create(ctx, e.all, e.ada, engagements.NewEngagement{
			ClientID: e.client, Name: fmt.Sprintf("E%02d", i), OwnerID: e.pete.UserID,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.cancelAt(t, g.ID, start.Add(time.Duration(i)*time.Minute))
		ids = append(ids, g.ID)
	}
	e.setNow(start.Add(48 * time.Hour))
	if n, err := e.svc.PurgeDue(ctx, 1, false); n != lifecycle.MaxPurgesPerRun || err != nil {
		t.Fatalf("first run: %d, %v", n, err)
	}
	last, err := e.engagements.Get(ctx, e.all, ids[len(ids)-1])
	if err != nil || last.State != lifecycle.Cancelled {
		t.Fatalf("the newest is left for the next run: %s, %v", last.State, err)
	}
	if n, err := e.svc.PurgeDue(ctx, 1, false); n != 1 || err != nil {
		t.Fatalf("second run: %d, %v", n, err)
	}
	audittest.Verify(t, e.db)
}

func TestOnlyDraftsAreDeleted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.move(t, lifecycle.Scoping, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.engagements.Delete(t.Context(), e.all, e.ada, e.own, e.get(t).Version); !errors.Is(err, engagements.ErrNotDraft) {
		t.Errorf("deleting a scoping engagement: %v", err)
	}
	// A client with a live engagement cannot be deleted.
	c, err := e.clients.Get(t.Context(), e.all, e.client)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.clients.Delete(t.Context(), e.all, e.ada, e.client, c.Version); !errors.Is(err, clients.ErrClientInUse) {
		t.Errorf("deleting the client: %v", err)
	}
}

func TestPurgeLeavesATombstone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	// Content of every kind.
	if _, err := e.scope.Create(ctx, e.peteSc, e.pete, e.own, scope.Input{Type: "ip", Value: "10.0.0.1", InScope: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.files.Upload(ctx, e.peteSc, e.pete, e.own, attachments.EngagementFiles(), "nmap.xml", 3, strings.NewReader("<x>")); err != nil {
		t.Fatal(err)
	}
	a, err := e.rules.CreateAuthorization(ctx, e.peteSc, e.pete, e.own, roe.AuthorizationInput{Type: "verbal", GrantedBy: "Jane", GrantedAt: e.clock.now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.files.Upload(ctx, e.peteSc, e.pete, e.own, attachments.AuthorizationDocuments(a.ID), "sow.pdf", 3, strings.NewReader("pdf")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.rules.CreateContact(ctx, e.peteSc, e.pete, e.own, roe.ContactInput{Name: "SOC", Phone: "112"}); err != nil {
		t.Fatal(err)
	}
	// A finding with an acknowledged out-of-scope asset: a timeline event
	// that references it.
	f, err := e.findings.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{
		Title: "XSS", Severity: "high", Assets: []findings.AssetInput{{Type: "ip", Value: "10.0.0.2"}},
		Acknowledge: []string{"asset.not_in_scope@0"}, Reason: "Sister host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.findings.AddComment(ctx, e.peteSc, e.pete, e.own, f.ID, "Confirmed."); err != nil {
		t.Fatal(err)
	}
	if err := e.move(t, lifecycle.Scoping, nil, ""); err != nil {
		t.Fatal(err)
	}

	// Only closed or cancelled engagements are purged.
	if err := e.svc.Purge(ctx, e.all, e.ada, e.own, e.get(t).Version, "Web"); !errors.Is(err, lifecycle.ErrNotPurgeable) {
		t.Fatalf("purging a scoping engagement: %v", err)
	}
	if err := e.move(t, lifecycle.Cancelled, nil, ""); err != nil {
		t.Fatal(err)
	}
	v := e.get(t).Version
	var fe *lifecycle.FieldError
	if err := e.svc.Purge(ctx, e.all, e.ada, e.own, v, "web"); !errors.As(err, &fe) || fe.Field != "confirm_name" {
		t.Fatalf("purge with a wrong name: %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeDenied); !ok || ev.Details["reason"] != "name_mismatch" {
		t.Errorf("denied purge event = %+v", ev)
	}
	if err := e.svc.Purge(ctx, e.all, e.ada, e.own, v-1, "Web"); !errors.Is(err, lifecycle.ErrVersionMismatch) {
		t.Errorf("stale purge: %v", err)
	}
	if n := countBlobs(t, e.backend); n != 2 {
		t.Fatalf("%d blobs before the purge", n)
	}
	if err := e.svc.Purge(ctx, e.all, e.ada, e.own, v, " Web "); err != nil {
		t.Fatal(err)
	}

	// The tombstone.
	g := e.get(t)
	if g.State != lifecycle.Purged || g.Name != "Web" || g.Description != "" || g.Client.Name != "ACME Ltd" ||
		g.Purged == nil || g.Purged.By.ID != e.ada.UserID || !g.Purged.At.Equal(e.clock.now()) || len(g.Team) != 0 ||
		len(g.Transitions) != 0 || g.Owner.ID != e.pete.UserID {
		t.Fatalf("tombstone = %+v", g)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeSuccess)
	if !ok || ev.Details["from"] != "cancelled" || ev.Details["files_deleted"] != "2" || ev.Details["scope_items_deleted"] != "1" ||
		ev.Details["authorizations_deleted"] != "1" || ev.Details["emergency_contacts_deleted"] != "1" ||
		ev.Details["timeline_events_deleted"] != "3" || ev.Details["assignments_deleted"] != "1" || ev.Details["findings_deleted"] != "1" {
		t.Errorf("purge event = %+v", ev)
	}
	if n := countBlobs(t, e.backend); n != 0 {
		t.Errorf("%d blobs after the purge", n)
	}
	// The purge report: counts and the confirmed blob removal.
	if r := g.Purged.Report; r.Mode != lifecycle.PurgeManual ||
		r.Files != 2 || r.Deleted["files"] != 2 || r.Deleted["findings"] != 1 || r.Deleted["scope_items"] != 1 ||
		r.Blobs == nil || r.Blobs.Removed != 2 || r.Blobs.Failed != 0 || r.RetentionDays != 0 {
		t.Errorf("purge report = %+v", r)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurgeFiles, audit.OutcomeSuccess); !ok ||
		ev.Details["files"] != "2" || ev.Details["removed"] != "2" || ev.Details["failed"] != "0" || ev.ActorID != e.ada.UserID {
		t.Errorf("purge files event = %+v", ev)
	}
	if ev.Details["mode"] != lifecycle.PurgeManual {
		t.Errorf("purge event mode = %q", ev.Details["mode"])
	}
	// Every engagement-bound table, found in the schema rather than listed,
	// so a table added later is covered.
	tables := engagementBoundTables(t, e.db)
	for _, want := range []string{"finding_assets", "finding_comments", "finding_editors", "evidence"} {
		if !slices.Contains(tables, want) {
			t.Fatalf("engagement-bound tables %v lack %s", tables, want)
		}
	}
	for _, table := range tables {
		var n int
		if err := e.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM `"+table+"` WHERE engagement_id = ?", e.own).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows left, %v", table, n, err)
		}
	}

	// The team no longer sees it; nothing of it exists or changes.
	if _, err := e.engagements.Get(ctx, e.peteSc, e.own); !errors.Is(err, engagements.ErrNotFound) {
		t.Errorf("the former team sees the tombstone: %v", err)
	}
	if _, err := e.rules.ListAuthorizations(ctx, e.all, e.own); !errors.Is(err, roe.ErrNotFound) {
		t.Errorf("authorizations of a tombstone: %v", err)
	}
	if _, err := e.rules.CreateContact(ctx, e.all, e.ada, e.own, roe.ContactInput{Name: "X", Phone: "1"}); !errors.Is(err, roe.ErrNotFound) {
		t.Errorf("new contact on a tombstone: %v", err)
	}
	if _, err := e.files.List(ctx, e.all, e.own, attachments.EngagementFiles()); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("files of a tombstone: %v", err)
	}
	if _, err := e.scope.List(ctx, e.all, e.own); !errors.Is(err, scope.ErrNotFound) {
		t.Errorf("scope of a tombstone: %v", err)
	}
	if _, err := e.svc.Timeline(ctx, e.all, e.own); !errors.Is(err, lifecycle.ErrNotFound) {
		t.Errorf("timeline of a tombstone: %v", err)
	}
	if _, err := e.findings.List(ctx, e.all, e.own); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("findings of a tombstone: %v", err)
	}
	if _, err := e.findings.Create(ctx, e.all, e.ada, e.own, findings.Input{Title: "X", Severity: "low"}); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("new finding on a tombstone: %v", err)
	}
	if _, err := e.engagements.Update(ctx, e.all, e.ada, e.own, g.Version, engagements.Update{Name: "X", OwnerID: e.pete.UserID}); !errors.Is(err, engagements.ErrPurged) {
		t.Errorf("updating a tombstone: %v", err)
	}
	if err := e.engagements.Assign(ctx, e.all, e.ada, e.own, e.paul.UserID); !errors.Is(err, engagements.ErrPurged) {
		t.Errorf("assigning to a tombstone: %v", err)
	}
	if err := e.engagements.Delete(ctx, e.all, e.ada, e.own, g.Version); !errors.Is(err, engagements.ErrPurged) {
		t.Errorf("deleting a tombstone: %v", err)
	}
	if err := e.svc.Purge(ctx, e.all, e.ada, e.own, g.Version, "Web"); !errors.Is(err, lifecycle.ErrPurged) {
		t.Errorf("purging a tombstone: %v", err)
	}

	// The client can go now; the tombstone keeps its name.
	c, err := e.clients.Get(ctx, e.all, e.client)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.clients.Delete(ctx, e.all, e.ada, e.client, c.Version); err != nil {
		t.Fatalf("deleting the client of a tombstone: %v", err)
	}
	if g := e.get(t); !g.Client.ID.IsZero() || g.Client.Name != "ACME Ltd" {
		t.Errorf("tombstone client after client deletion = %+v", g.Client)
	}
	list, err := e.engagements.List(ctx, e.all)
	if err != nil || len(list) != 1 || list[0].State != lifecycle.Purged || list[0].Client.Name != "ACME Ltd" {
		t.Errorf("list = %+v, %v", list, err)
	}
	audittest.Verify(t, e.db)
}

// engagementBoundTables lists the tables of the schema with an
// engagement_id column.
func engagementBoundTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT table_name FROM information_schema.columns
		WHERE table_schema = DATABASE() AND column_name = 'engagement_id' ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func countBlobs(t *testing.T, b storage.Backend) int {
	t.Helper()
	n := 0
	if err := b.List(t.Context(), time.Now().Add(time.Hour), func(storage.Object) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

func states(s []lifecycle.State) []string {
	out := make([]string, 0, len(s))
	for _, x := range s {
		out = append(out, string(x))
	}
	return out
}
