//go:build integration

package clients_test

import (
	"bytes"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	svc *clients.Service
	db  *sql.DB
	log *bytes.Buffer
	ada audit.Actor
	// all is the admin scope (every client).
	all  policy.InternalScope
	logM *sync.Mutex
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	var buf bytes.Buffer
	mu := &sync.Mutex{}
	logger := slog.New(slog.NewJSONHandler(lockedWriter{mu: mu, w: &buf}, nil))
	rec := audittest.New(t, pool, logger, nil)
	ada, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	all, _ := policy.InternalScopeFor(identity.Principal{UserID: ada, Role: identity.RoleAdmin, State: identity.StateFull})
	return &env{
		all: all,
		svc: clients.New(clients.Options{DB: pool, Audit: rec}), db: pool, log: &buf, logM: mu,
		ada: audit.Actor{UserID: ada, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"},
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (e *env) events(t *testing.T) []audit.Event { return audittest.Events(t, e.db) }

func (e *env) lastEvent(t *testing.T) audit.Event {
	t.Helper()
	evs := e.events(t)
	if len(evs) == 0 {
		t.Fatal("no audit events")
	}
	return evs[len(evs)-1]
}

func (e *env) mustClient(t *testing.T, name string) clients.Client {
	t.Helper()
	c, err := e.svc.Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *env) mustContact(t *testing.T, cid id.ID, in clients.ContactInput) clients.Contact {
	t.Helper()
	k, err := e.svc.CreateContact(t.Context(), e.all, e.ada, cid, in)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestClientLifecycle(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	c, err := e.svc.Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: "  ACME Ltd ", Notes: "line one\r\nline two  "})
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "ACME Ltd" || *c.Notes != "line one\nline two" || c.Version != 1 || len(c.Contacts) != 0 {
		t.Errorf("created = %+v", c)
	}
	ev := e.lastEvent(t)
	if ev.Action != audit.ActionClientCreate || ev.TargetID != c.ID || ev.ActorID != e.ada.UserID || ev.Details["fields"] != "name,notes" {
		t.Errorf("create event = %+v", ev)
	}

	// Update with the current version bumps it and names the changed fields.
	c2, err := e.svc.Update(t.Context(), e.all, e.ada, c.ID, 1, clients.ClientInput{Name: "ACME Ltd", Notes: "new"})
	if err != nil || c2.Version != 2 || *c2.Notes != "new" {
		t.Fatalf("update = %+v, %v", c2, err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionClientUpdate || ev.Details["changed"] != "notes" {
		t.Errorf("update event = %+v", ev)
	}

	// A stale version changes nothing.
	n := len(e.events(t))
	if _, err := e.svc.Update(t.Context(), e.all, e.ada, c.ID, 1, clients.ClientInput{Name: "Overwritten"}); !errors.Is(err, clients.ErrVersionMismatch) {
		t.Errorf("stale update: %v", err)
	}
	if got, _ := e.svc.Get(t.Context(), e.all, c.ID); got.Name != "ACME Ltd" || got.Version != 2 {
		t.Errorf("after stale update = %+v", got)
	}
	// An unchanged save keeps the version and records nothing.
	if c3, err := e.svc.Update(t.Context(), e.all, e.ada, c.ID, 2, clients.ClientInput{Name: " ACME Ltd", Notes: "new"}); err != nil || c3.Version != 2 {
		t.Errorf("unchanged save = %+v, %v", c3, err)
	}
	if len(e.events(t)) != n {
		t.Error("a refused or unchanged update was audited as a change")
	}

	// Names are not unique.
	e.mustClient(t, "ACME Ltd")
	e.mustClient(t, "Beta Kft.")
	list, err := e.svc.List(t.Context(), e.all)
	if err != nil || len(list) != 3 || list[2].Name != "Beta Kft." {
		t.Errorf("list = %+v, %v", list, err)
	}

	// Delete needs the current version and removes the contacts.
	e.mustContact(t, c.ID, clients.ContactInput{Name: "Kovács Lajos"})
	e.mustContact(t, c.ID, clients.ContactInput{Name: "Kovács Lajos"}) // names repeat
	if err := e.svc.Delete(t.Context(), e.all, e.ada, c.ID, 1); !errors.Is(err, clients.ErrVersionMismatch) {
		t.Errorf("stale delete: %v", err)
	}
	if err := e.svc.Delete(t.Context(), e.all, e.ada, c.ID, 2); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionClientDelete || ev.Details["contacts_deleted"] != "2" {
		t.Errorf("delete event = %+v", ev)
	}
	if _, err := e.svc.Get(t.Context(), e.all, c.ID); !errors.Is(err, clients.ErrNotFound) {
		t.Errorf("deleted client: %v", err)
	}
	var left int
	if err := e.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM client_contacts WHERE client_id = ?", c.ID).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d contacts left after delete (%v)", left, err)
	}
	if err := e.svc.Delete(t.Context(), e.all, e.ada, c.ID, 2); !errors.Is(err, clients.ErrNotFound) {
		t.Errorf("delete again: %v", err)
	}
	audittest.Verify(t, e.db)
}

func TestValidation(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	c := e.mustClient(t, "ACME")
	long := func(n int) string { return strings.Repeat("x", n) }
	clientCases := map[string]struct {
		in    clients.ClientInput
		field string
	}{
		"empty name":      {clients.ClientInput{Name: "   "}, "name"},
		"long name":       {clients.ClientInput{Name: long(201)}, "name"},
		"newline name":    {clients.ClientInput{Name: "a\nb"}, "name"},
		"bidi name":       {clients.ClientInput{Name: "ACME\u202egnp.exe"}, "name"},
		"control notes":   {clients.ClientInput{Name: "a", Notes: "x\x00y"}, "notes"},
		"long notes":      {clients.ClientInput{Name: "a", Notes: long(10001)}, "notes"},
		"invalid UTF-8":   {clients.ClientInput{Name: "a\xff"}, "name"},
		"max name ok":     {clients.ClientInput{Name: strings.Repeat("é", 200)}, ""},
		"max notes ok":    {clients.ClientInput{Name: "a", Notes: long(10000)}, ""},
		"emoji name ok":   {clients.ClientInput{Name: "ACME 🚀"}, ""},
		"tab in notes ok": {clients.ClientInput{Name: "a", Notes: "a\tb"}, ""},
	}
	for name, tc := range clientCases {
		_, err := e.svc.Create(t.Context(), e.all, e.ada, tc.in)
		var fe *clients.FieldError
		if tc.field == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		} else if !errors.As(err, &fe) || fe.Field != tc.field {
			t.Errorf("%s: %v, want invalid %s", name, err, tc.field)
		}
	}

	contactCases := map[string]struct {
		in    clients.ContactInput
		field string
	}{
		"empty name":      {clients.ContactInput{Name: ""}, "name"},
		"long title":      {clients.ContactInput{Name: "a", Title: long(201)}, "title"},
		"bad email":       {clients.ContactInput{Name: "a", Email: "not an address"}, "email"},
		"email no domain": {clients.ContactInput{Name: "a", Email: "a@"}, "email"},
		"long email":      {clients.ContactInput{Name: "a", Email: long(250) + "@x.test"}, "email"},
		"phone letters":   {clients.ContactInput{Name: "a", Phone: "<script>"}, "phone"},
		"long phone":      {clients.ContactInput{Name: "a", Phone: strings.Repeat("1", 51)}, "phone"},
		"phone ok":        {clients.ContactInput{Name: "a", Phone: "+36 (1) 234-5678 ext. 12"}, ""},
		"blank email ok":  {clients.ContactInput{Name: "a", Email: "   "}, ""},
	}
	for name, tc := range contactCases {
		k, err := e.svc.CreateContact(t.Context(), e.all, e.ada, c.ID, tc.in)
		var fe *clients.FieldError
		if tc.field == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			} else if tc.in.Email != "" && k.Email != "" {
				t.Errorf("%s: blank e-mail stored as %q", name, k.Email)
			}
		} else if !errors.As(err, &fe) || fe.Field != tc.field {
			t.Errorf("%s: %v, want invalid %s", name, err, tc.field)
		}
	}
}

func TestContactEmailIsUniqueAcrossClients(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	acme, beta := e.mustClient(t, "ACME"), e.mustClient(t, "Beta")
	lajos := e.mustContact(t, acme.ID, clients.ContactInput{Name: "Kovács Lajos", Email: " Lajos.Kovacs@ACME.test "})
	if lajos.Email != "lajos.kovacs@acme.test" {
		t.Errorf("stored address = %q", lajos.Email)
	}

	// The same address, in any case, is refused at any client.
	for _, cid := range []id.ID{acme.ID, beta.ID} {
		if _, err := e.svc.CreateContact(t.Context(), e.all, e.ada, cid, clients.ContactInput{
			Name: "Kovács Lajos", Email: "LAJOS.KOVACS@acme.test",
		}); !errors.Is(err, clients.ErrEmailTaken) {
			t.Errorf("duplicate address: %v", err)
		}
	}
	// The same name without an address is fine, several times.
	e.mustContact(t, beta.ID, clients.ContactInput{Name: "Kovács Lajos"})
	e.mustContact(t, beta.ID, clients.ContactInput{Name: "Kovács Lajos"})

	// Changing another contact to the taken address is refused.
	other := e.mustContact(t, beta.ID, clients.ContactInput{Name: "Other", Email: "other@beta.test"})
	if _, err := e.svc.UpdateContact(t.Context(), e.all, e.ada, beta.ID, other.ID, other.Version, clients.ContactInput{
		Name: "Other", Email: "lajos.kovacs@acme.test",
	}); !errors.Is(err, clients.ErrEmailTaken) {
		t.Errorf("update to taken address: %v", err)
	}

	// Concurrent creates with one address: exactly one wins.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 6 {
		wg.Go(func() {
			_, err := e.svc.CreateContact(t.Context(), e.all, e.ada, beta.ID, clients.ContactInput{Name: "Race", Email: "race@beta.test"})
			if err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			} else if !errors.Is(err, clients.ErrEmailTaken) {
				t.Errorf("concurrent create: %v", err)
			}
		})
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("%d concurrent creates with one address succeeded", wins)
	}
}

func TestContactUpdateAndDelete(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	acme, beta := e.mustClient(t, "ACME"), e.mustClient(t, "Beta")
	k := e.mustContact(t, acme.ID, clients.ContactInput{Name: "K", Title: "CISO", Email: "k@acme.test", Phone: "1", Notes: "n"})
	if ev := e.lastEvent(t); ev.Action != audit.ActionContactCreate || ev.TargetID != k.ID ||
		ev.Details["client_id"] != acme.ID.String() || ev.Details["fields"] != "name,title,email,phone,notes" {
		t.Errorf("create event = %+v", ev)
	}

	// Through another client the contact does not exist.
	if _, err := e.svc.UpdateContact(t.Context(), e.all, e.ada, beta.ID, k.ID, k.Version, clients.ContactInput{Name: "x"}); !errors.Is(err, clients.ErrNotFound) {
		t.Errorf("update through another client: %v", err)
	}
	if err := e.svc.DeleteContact(t.Context(), e.all, e.ada, beta.ID, k.ID, k.Version); !errors.Is(err, clients.ErrNotFound) {
		t.Errorf("delete through another client: %v", err)
	}

	// Fields left out are cleared.
	k2, err := e.svc.UpdateContact(t.Context(), e.all, e.ada, acme.ID, k.ID, k.Version, clients.ContactInput{Name: "K"})
	if err != nil || k2.Title != "" || k2.Email != "" || k2.Phone != "" || k2.Notes != "" || k2.Version != k.Version+1 {
		t.Fatalf("update = %+v, %v", k2, err)
	}
	if ev := e.lastEvent(t); ev.Details["changed"] != "title,email,phone,notes" {
		t.Errorf("update event = %+v", ev)
	}
	if _, err := e.svc.UpdateContact(t.Context(), e.all, e.ada, acme.ID, k.ID, k.Version, clients.ContactInput{Name: "stale"}); !errors.Is(err, clients.ErrVersionMismatch) {
		t.Errorf("stale update: %v", err)
	}
	// The freed address can be used again.
	e.mustContact(t, beta.ID, clients.ContactInput{Name: "New owner", Email: "k@acme.test"})

	if err := e.svc.DeleteContact(t.Context(), e.all, e.ada, acme.ID, k.ID, k.Version); !errors.Is(err, clients.ErrVersionMismatch) {
		t.Errorf("stale delete: %v", err)
	}
	if err := e.svc.DeleteContact(t.Context(), e.all, e.ada, acme.ID, k.ID, k2.Version); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionContactDelete || ev.TargetID != k.ID {
		t.Errorf("delete event = %+v", ev)
	}
	if c, _ := e.svc.Get(t.Context(), e.all, acme.ID); len(c.Contacts) != 0 {
		t.Errorf("contacts after delete = %+v", c.Contacts)
	}
	missing, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateContact(t.Context(), e.all, e.ada, missing, clients.ContactInput{Name: "x"}); !errors.Is(err, clients.ErrNotFound) {
		t.Errorf("contact of a missing client: %v", err)
	}
}

// TestPortalContactsKeepTheirLink: the address of a contact with a portal
// account is its login identifier; it cannot change, and neither the
// contact nor its client can be deleted.
func TestPortalContactsKeepTheirLink(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(t.Context(),
		`INSERT INTO users (id, email, display_name, role) VALUES (?, 'carol@client.test', 'Carol', 'client')`, uid); err != nil {
		t.Fatal(err)
	}
	cid, err := dbtest.LinkPortalUser(t.Context(), e.db, uid)
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.Get(t.Context(), e.all, cid)
	if err != nil || len(c.Contacts) != 1 || !c.Contacts[0].PortalAccess {
		t.Fatalf("portal client = %+v, %v", c, err)
	}
	k := c.Contacts[0]

	if _, err := e.svc.UpdateContact(t.Context(), e.all, e.ada, cid, k.ID, k.Version, clients.ContactInput{
		Name: k.Name, Email: "carol.new@client.test",
	}); !errors.Is(err, clients.ErrPortalAccess) {
		t.Errorf("change portal address: %v", err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionContactUpdate || ev.Outcome != audit.OutcomeDenied || ev.Details["reason"] != "portal_access" {
		t.Errorf("denied event = %+v", ev)
	}
	// Other fields may change; the address stays (case-insensitively equal).
	k2, err := e.svc.UpdateContact(t.Context(), e.all, e.ada, cid, k.ID, k.Version, clients.ContactInput{
		Name: "Carol C.", Title: "IT lead", Email: "CAROL@client.test",
	})
	if err != nil || k2.Email != "carol@client.test" || k2.Title != "IT lead" {
		t.Errorf("update portal contact = %+v, %v", k2, err)
	}
	if err := e.svc.DeleteContact(t.Context(), e.all, e.ada, cid, k.ID, k2.Version); !errors.Is(err, clients.ErrPortalAccess) {
		t.Errorf("delete portal contact: %v", err)
	}
	cur, _ := e.svc.Get(t.Context(), e.all, cid)
	if err := e.svc.Delete(t.Context(), e.all, e.ada, cid, cur.Version); !errors.Is(err, clients.ErrPortalAccess) {
		t.Errorf("delete portal client: %v", err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionClientDelete || ev.Outcome != audit.OutcomeDenied {
		t.Errorf("denied delete event = %+v", ev)
	}
	if _, err := e.svc.Get(t.Context(), e.all, cid); err != nil {
		t.Errorf("portal client gone: %v", err)
	}
}

// TestAuditHoldsNoContactDetails: the append-only audit log and the
// application log name changed fields, never their values, so contact
// details stay erasable.
func TestAuditHoldsNoContactDetails(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	secrets := []string{"Canary Client Zrt", "Canaryname Kovács", "Canary-Title", "canary.person@pii.test", "+36 99 123 4567", "canary notes text"}
	c, err := e.svc.Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: secrets[0], Notes: secrets[5]})
	if err != nil {
		t.Fatal(err)
	}
	k := e.mustContact(t, c.ID, clients.ContactInput{Name: secrets[1], Title: secrets[2], Email: secrets[3], Phone: secrets[4], Notes: secrets[5]})
	k, err = e.svc.UpdateContact(t.Context(), e.all, e.ada, c.ID, k.ID, k.Version, clients.ContactInput{
		Name: secrets[1] + " Jr", Title: secrets[2], Email: "x" + secrets[3], Phone: secrets[4], Notes: secrets[5] + "!",
	})
	if err != nil {
		t.Fatal(err)
	}
	// A refused duplicate must not leak either (the driver error names the value).
	if _, err := e.svc.CreateContact(t.Context(), e.all, e.ada, c.ID, clients.ContactInput{Name: "y", Email: "x" + secrets[3]}); !errors.Is(err, clients.ErrEmailTaken) {
		t.Fatalf("duplicate: %v", err)
	}
	if err := e.svc.DeleteContact(t.Context(), e.all, e.ada, c.ID, k.ID, k.Version); err != nil {
		t.Fatal(err)
	}
	cur, _ := e.svc.Get(t.Context(), e.all, c.ID)
	if err := e.svc.Delete(t.Context(), e.all, e.ada, c.ID, cur.Version); err != nil {
		t.Fatal(err)
	}

	var stored strings.Builder
	rows, err := e.db.QueryContext(t.Context(), "SELECT action, details FROM audit_events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var action, details string
		if err := rows.Scan(&action, &details); err != nil {
			t.Fatal(err)
		}
		stored.WriteString(action + " " + details + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	e.logM.Lock()
	logged := e.log.String()
	e.logM.Unlock()
	for _, s := range secrets {
		for where, text := range map[string]string{"audit table": stored.String(), "application log": logged} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
				t.Errorf("%s contains %q", where, s)
			}
		}
	}
	if !strings.Contains(stored.String(), "client.contact_update") {
		t.Errorf("events missing:\n%s", stored.String())
	}
}
