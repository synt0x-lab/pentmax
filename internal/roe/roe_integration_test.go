//go:build integration

package roe_test

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/roe"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	svc         *roe.Service
	files       *attachments.Service
	engagements *engagements.Service
	backend     storage.Backend
	db          *sql.DB
	ada, pete   audit.Actor
	paul        audit.Actor
	// all is the admin scope; peteSc and paulSc are pentesters' scopes.
	all, peteSc, paulSc policy.InternalScope
	// own is assigned to Pete (owner); Paul is not on it.
	own id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	backend, err := storage.OpenVolume(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	keys, err := storage.NewKeyring(k)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{
		engagements: engagements.New(engagements.Options{DB: pool, Audit: rec}),
		files:       attachments.New(attachments.Options{DB: pool, Audit: rec, Keys: keys, Backend: backend, MaxBytes: 1 << 20}),
		backend:     backend,
		db:          pool,
	}
	e.svc = roe.New(roe.Options{DB: pool, Audit: rec, Blobs: e.files})
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.paul = audit.Actor{UserID: paulID, Source: audit.SourceHTTP, ClientIP: "198.51.100.9"}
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

func (e *env) blobs(t *testing.T) int {
	t.Helper()
	n := 0
	if err := e.backend.List(t.Context(), time.Now().Add(time.Hour), func(storage.Object) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

// noPersonalData fails if an audit event contains one of the values.
func noPersonalData(t *testing.T, db *sql.DB, values ...string) {
	t.Helper()
	for _, ev := range audittest.Events(t, db) {
		for k, v := range ev.Details {
			for _, p := range values {
				if strings.Contains(v, p) {
					t.Errorf("audit event %s detail %s contains %q", ev.Action, k, p)
				}
			}
		}
	}
}

func verbal(grantedAt time.Time) roe.AuthorizationInput {
	return roe.AuthorizationInput{
		Type: "verbal", GrantedBy: "Jane Doe, CISO", GrantedAt: grantedAt, Notes: "Phone call: all of *.example.com",
	}
}

func TestAuthorizationWithDocuments(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	granted := time.Now().Add(-48 * time.Hour).Truncate(time.Second).UTC()

	a, err := e.svc.CreateAuthorization(ctx, e.peteSc, e.pete, e.own, verbal(granted))
	if err != nil {
		t.Fatal(err)
	}
	if a.Type != roe.TypeVerbal || a.GrantedBy != "Jane Doe, CISO" || !a.GrantedAt.Equal(granted) || a.Version != 1 ||
		a.RecordedBy != e.pete.UserID || a.RecorderName != "pete" || a.ValidFrom != nil || len(a.Documents) != 0 {
		t.Fatalf("created = %+v", a)
	}

	// A document belongs to the authorization only.
	doc := []byte("%PDF-1.7 signed")
	owner := attachments.AuthorizationDocuments(a.ID)
	f, err := e.files.Upload(ctx, e.peteSc, e.pete, e.own, owner, "signed contract.pdf", int64(len(doc)), bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if general, err := e.files.List(ctx, e.peteSc, e.own, attachments.EngagementFiles()); err != nil || len(general) != 0 {
		t.Errorf("general files = %+v, %v; the document must not be one", general, err)
	}
	if _, err := e.files.Open(ctx, e.peteSc, e.pete, e.own, attachments.EngagementFiles(), f.ID); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("document opened as a general file: %v", err)
	}
	b, err := e.svc.CreateAuthorization(ctx, e.all, e.ada, e.own, roe.AuthorizationInput{
		Type: "email", GrantedBy: "John Roe", GrantedAt: granted.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.files.Open(ctx, e.peteSc, e.pete, e.own, attachments.AuthorizationDocuments(b.ID), f.ID); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("document opened under another authorization: %v", err)
	}
	if _, err := e.files.Upload(ctx, e.peteSc, e.pete, e.own, attachments.AuthorizationDocuments(e.own), "x", 1, strings.NewReader("x")); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("upload for an unknown authorization: %v", err)
	}
	d, err := e.files.Open(ctx, e.peteSc, e.pete, e.own, owner, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(d)
	_ = d.Close()
	if err != nil || !bytes.Equal(got, doc) {
		t.Fatalf("document content = %q, %v", got, err)
	}

	list, err := e.svc.ListAuthorizations(ctx, e.peteSc, e.own)
	if err != nil || len(list) != 2 || list[0].ID != b.ID || list[1].ID != a.ID ||
		len(list[1].Documents) != 1 || list[1].Documents[0].ID != f.ID || len(list[0].Documents) != 0 {
		t.Fatalf("list = %+v, %v", list, err)
	}

	// Update: versioned; an unchanged save keeps the version; documents stay.
	in := verbal(granted)
	until := granted.Add(30 * 24 * time.Hour)
	in.ValidFrom, in.ValidUntil = &granted, &until
	a2, err := e.svc.UpdateAuthorization(ctx, e.peteSc, e.pete, e.own, a.ID, a.Version, in)
	if err != nil || a2.Version != 2 || a2.ValidFrom == nil || !a2.ValidFrom.Equal(granted) || len(a2.Documents) != 1 {
		t.Fatalf("update = %+v, %v", a2, err)
	}
	if _, err := e.svc.UpdateAuthorization(ctx, e.peteSc, e.pete, e.own, a.ID, a.Version, in); !errors.Is(err, roe.ErrVersionMismatch) {
		t.Errorf("stale update: %v", err)
	}
	if same, err := e.svc.UpdateAuthorization(ctx, e.peteSc, e.pete, e.own, a.ID, a2.Version, in); err != nil || same.Version != 2 {
		t.Errorf("unchanged save = %+v, %v", same, err)
	}
	up, ok := audittest.Find(t, e.db, audit.ActionAuthorizationUpdate, audit.OutcomeSuccess)
	if !ok || up.TargetID != e.own || up.Details["changed"] != "valid_from,valid_until" || up.Details["valid_from"] != granted.Format(time.RFC3339) {
		t.Errorf("update event = %+v", up)
	}

	// Delete: stale version refused; then the documents and their blobs go.
	if err := e.svc.DeleteAuthorization(ctx, e.peteSc, e.pete, e.own, a.ID, 1); !errors.Is(err, roe.ErrVersionMismatch) {
		t.Errorf("stale delete: %v", err)
	}
	if n := e.blobs(t); n != 1 {
		t.Fatalf("%d blobs before delete", n)
	}
	if err := e.svc.DeleteAuthorization(ctx, e.peteSc, e.pete, e.own, a.ID, a2.Version); err != nil {
		t.Fatal(err)
	}
	if n := e.blobs(t); n != 0 {
		t.Errorf("%d blobs after deleting the authorization", n)
	}
	if _, err := e.files.Open(ctx, e.all, e.ada, e.own, owner, f.ID); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("document after deleting its authorization: %v", err)
	}
	del, ok := audittest.Find(t, e.db, audit.ActionAuthorizationDelete, audit.OutcomeSuccess)
	if !ok || del.Details["authorization_id"] != a.ID.String() || del.Details["documents_deleted"] != "1" || del.Details["type"] != "verbal" {
		t.Errorf("delete event = %+v", del)
	}
	upload, ok := audittest.Find(t, e.db, audit.ActionFileUpload, audit.OutcomeSuccess)
	if !ok || upload.Details["purpose"] != "authorization" || upload.Details["authorization_id"] != a.ID.String() {
		t.Errorf("document upload event = %+v", upload)
	}
	noPersonalData(t, e.db, "Jane", "John", "Phone call", "signed contract")
	audittest.Verify(t, e.db)
}

func TestWindowsAndContacts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	start := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)

	late, err := e.svc.CreateWindow(ctx, e.peteSc, e.pete, e.own, roe.WindowInput{StartsAt: start.Add(24 * time.Hour), EndsAt: start.Add(34 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	early, err := e.svc.CreateWindow(ctx, e.all, e.ada, e.own, roe.WindowInput{StartsAt: start, EndsAt: start.Add(10 * time.Hour), Notes: "office hours"})
	if err != nil {
		t.Fatal(err)
	}
	ws, err := e.svc.ListWindows(ctx, e.peteSc, e.own)
	if err != nil || len(ws) != 2 || ws[0].ID != early.ID || ws[1].ID != late.ID || !ws[0].StartsAt.Equal(start) {
		t.Fatalf("windows = %+v, %v", ws, err)
	}
	moved, err := e.svc.UpdateWindow(ctx, e.peteSc, e.pete, e.own, late.ID, late.Version,
		roe.WindowInput{StartsAt: start.Add(48 * time.Hour), EndsAt: start.Add(58 * time.Hour)})
	if err != nil || moved.Version != 2 {
		t.Fatalf("update window = %+v, %v", moved, err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionTestingWindowUpdate, audit.OutcomeSuccess); !ok ||
		ev.Details["changed"] != "starts_at,ends_at" || ev.Details["starts_at"] != "2026-12-04T08:00:00Z" {
		t.Errorf("window update event = %+v", ev)
	}
	if err := e.svc.DeleteWindow(ctx, e.peteSc, e.pete, e.own, early.ID, early.Version); err != nil {
		t.Fatal(err)
	}

	c, err := e.svc.CreateContact(ctx, e.peteSc, e.pete, e.own, roe.ContactInput{
		Name: "Sam Soc", Role: "Client SOC on call", Phone: "+36 1 555 0100", Email: "Soc@Example.test",
	})
	if err != nil || c.Email != "soc@example.test" || c.Version != 1 {
		t.Fatalf("create contact = %+v, %v", c, err)
	}
	if _, err := e.svc.CreateContact(ctx, e.peteSc, e.pete, e.own, roe.ContactInput{Name: "Ghost"}); err == nil {
		t.Error("a contact without phone and e-mail was stored")
	}
	c2, err := e.svc.UpdateContact(ctx, e.peteSc, e.pete, e.own, c.ID, c.Version, roe.ContactInput{
		Name: "Sam Soc", Role: "Client SOC on call", Phone: "+36 1 555 0199", Email: "soc@example.test",
	})
	if err != nil || c2.Version != 2 || c2.Phone != "+36 1 555 0199" {
		t.Fatalf("update contact = %+v, %v", c2, err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEmergencyContactUpdate, audit.OutcomeSuccess); !ok || ev.Details["changed"] != "phone" {
		t.Errorf("contact update event = %+v", ev)
	}
	if err := e.svc.DeleteContact(ctx, e.peteSc, e.pete, e.own, c.ID, c.Version); !errors.Is(err, roe.ErrVersionMismatch) {
		t.Errorf("stale contact delete: %v", err)
	}
	cs, err := e.svc.ListContacts(ctx, e.peteSc, e.own)
	if err != nil || len(cs) != 1 {
		t.Fatalf("contacts = %+v, %v", cs, err)
	}
	if err := e.svc.DeleteContact(ctx, e.peteSc, e.pete, e.own, c.ID, c2.Version); err != nil {
		t.Fatal(err)
	}
	// The phone is searched with its spaces: bare digits like "555" also
	// occur in the hex of random IDs.
	noPersonalData(t, e.db, "Sam", "soc@", "1 555 0199", "office hours")
	audittest.Verify(t, e.db)
}

func TestContactLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i := range roe.MaxContacts {
		if _, err := e.svc.CreateContact(t.Context(), e.all, e.ada, e.own, roe.ContactInput{Name: "C", Phone: "1" + strings.Repeat("0", i%5)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.CreateContact(t.Context(), e.all, e.ada, e.own, roe.ContactInput{Name: "C", Phone: "1"}); !errors.Is(err, roe.ErrTooMany) {
		t.Errorf("contact %d: %v", roe.MaxContacts+1, err)
	}
}

// TestRulesOfForeignEngagementsDoNotExist: a pentester who is not on the
// team gets ErrNotFound for every operation, exactly like for a missing
// engagement, and changes nothing.
func TestRulesOfForeignEngagementsDoNotExist(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	a, err := e.svc.CreateAuthorization(ctx, e.all, e.ada, e.own, verbal(time.Now().Add(-time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	w, err := e.svc.CreateWindow(ctx, e.all, e.ada, e.own, roe.WindowInput{StartsAt: start, EndsAt: start.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.CreateContact(ctx, e.all, e.ada, e.own, roe.ContactInput{Name: "SOC", Phone: "112"})
	if err != nil {
		t.Fatal(err)
	}
	missing, err := id.New()
	if err != nil {
		t.Fatal(err)
	}

	for _, eid := range []id.ID{e.own, missing} {
		ops := map[string]error{}
		_, ops["list authorizations"] = e.svc.ListAuthorizations(ctx, e.paulSc, eid)
		_, ops["create authorization"] = e.svc.CreateAuthorization(ctx, e.paulSc, e.paul, eid, verbal(time.Now()))
		_, ops["update authorization"] = e.svc.UpdateAuthorization(ctx, e.paulSc, e.paul, eid, a.ID, a.Version, verbal(time.Now()))
		ops["delete authorization"] = e.svc.DeleteAuthorization(ctx, e.paulSc, e.paul, eid, a.ID, a.Version)
		_, ops["list windows"] = e.svc.ListWindows(ctx, e.paulSc, eid)
		_, ops["create window"] = e.svc.CreateWindow(ctx, e.paulSc, e.paul, eid, roe.WindowInput{StartsAt: start, EndsAt: start.Add(time.Hour)})
		_, ops["update window"] = e.svc.UpdateWindow(ctx, e.paulSc, e.paul, eid, w.ID, w.Version, roe.WindowInput{StartsAt: start, EndsAt: start.Add(2 * time.Hour)})
		ops["delete window"] = e.svc.DeleteWindow(ctx, e.paulSc, e.paul, eid, w.ID, w.Version)
		_, ops["list contacts"] = e.svc.ListContacts(ctx, e.paulSc, eid)
		_, ops["create contact"] = e.svc.CreateContact(ctx, e.paulSc, e.paul, eid, roe.ContactInput{Name: "X", Phone: "1"})
		_, ops["update contact"] = e.svc.UpdateContact(ctx, e.paulSc, e.paul, eid, c.ID, c.Version, roe.ContactInput{Name: "X", Phone: "1"})
		ops["delete contact"] = e.svc.DeleteContact(ctx, e.paulSc, e.paul, eid, c.ID, c.Version)
		for op, err := range ops {
			if !errors.Is(err, roe.ErrNotFound) {
				t.Errorf("%s on %s: %v, want ErrNotFound", op, eid, err)
			}
		}
	}
	// A record ID under the wrong engagement does not exist for an admin
	// either.
	if err := e.svc.DeleteWindow(ctx, e.all, e.ada, missing, w.ID, w.Version); !errors.Is(err, roe.ErrNotFound) {
		t.Errorf("window under a missing engagement: %v", err)
	}
	if as, _ := e.svc.ListAuthorizations(ctx, e.all, e.own); len(as) != 1 || as[0].Version != 1 {
		t.Errorf("authorizations changed: %+v", as)
	}
}

func TestEngagementDeletionTakesTheRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	a, err := e.svc.CreateAuthorization(ctx, e.all, e.ada, e.own, verbal(time.Now().Add(-time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.files.Upload(ctx, e.all, e.ada, e.own, attachments.AuthorizationDocuments(a.ID), "a.txt", 1, strings.NewReader("a")); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	if _, err := e.svc.CreateWindow(ctx, e.all, e.ada, e.own, roe.WindowInput{StartsAt: start, EndsAt: start.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateContact(ctx, e.all, e.ada, e.own, roe.ContactInput{Name: "SOC", Email: "soc@example.test"}); err != nil {
		t.Fatal(err)
	}
	g, err := e.engagements.Get(ctx, e.all, e.own)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.engagements.Delete(ctx, e.all, e.ada, e.own, g.Version); err != nil {
		t.Fatal(err)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionEngagementDelete, audit.OutcomeSuccess)
	if !ok || ev.Details["authorizations_deleted"] != "1" || ev.Details["testing_windows_deleted"] != "1" ||
		ev.Details["emergency_contacts_deleted"] != "1" || ev.Details["files_deleted"] != "1" {
		t.Errorf("engagement delete event = %+v", ev)
	}
	for _, table := range []string{"testing_authorizations", "testing_windows", "emergency_contacts", "attachments"} {
		var n int
		if err := e.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows left, %v", table, n, err)
		}
	}
	// The blob is an orphan now; the sweeper removes it.
	if n, err := e.files.SweepOrphans(ctx, time.Now().Add(time.Minute)); err != nil || n != 1 {
		t.Errorf("sweep: %d, %v", n, err)
	}
}
