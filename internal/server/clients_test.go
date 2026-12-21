package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// IDs that make the fake return specific errors.
var (
	clientOK      = mustID("01900000-0000-7000-8000-0000000000c1")
	clientMissing = mustID("01900000-0000-7000-8000-0000000000c2")
	clientPortal  = mustID("01900000-0000-7000-8000-0000000000c3")
	contactOK     = mustID("01900000-0000-7000-8000-0000000000d1")
)

// fakeClients records calls and keeps one client at version 3.
type fakeClients struct {
	mu    sync.Mutex
	calls []string
}

const fakeVersion = 3

func (f *fakeClients) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeClients) check(cid id.ID, version uint32) error {
	switch {
	case cid == clientMissing:
		return clients.ErrNotFound
	case version != fakeVersion:
		return clients.ErrVersionMismatch
	case cid == clientPortal:
		return clients.ErrPortalAccess
	}
	return nil
}

func (f *fakeClients) client(cid id.ID) clients.Client {
	t := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	return clients.Client{
		ID: cid, Name: "ACME Ltd", Notes: ptr("n"), Version: fakeVersion, CreatedAt: t, UpdatedAt: t,
		Contacts: []clients.Contact{
			{ID: contactOK, ClientID: cid, Name: "Kovács Lajos", Email: "lajos@acme.test", Version: 1, CreatedAt: t, UpdatedAt: t},
			{ID: contactOK, ClientID: cid, Name: "No Mail", Version: 1, PortalAccess: true, CreatedAt: t, UpdatedAt: t},
		},
	}
}

func (f *fakeClients) List(context.Context, policy.InternalScope) ([]clients.Summary, error) {
	return []clients.Summary{{ID: clientOK, Name: "ACME Ltd", ContactCount: 2, Version: fakeVersion}}, nil
}

func (f *fakeClients) Get(_ context.Context, sc policy.InternalScope, cid id.ID) (clients.Client, error) {
	if cid == clientMissing || !sc.All() && cid != clientOK {
		return clients.Client{}, clients.ErrNotFound
	}
	c := f.client(cid)
	if !sc.ClientNotes() {
		c.Notes = nil
	}
	return c, nil
}

func (f *fakeClients) Create(_ context.Context, _ policy.InternalScope, a audit.Actor, in clients.ClientInput) (clients.Client, error) {
	f.note("create " + a.UserID.String() + " " + a.Source + " " + in.Name + "|" + in.Notes)
	if in.Name == "" {
		return clients.Client{}, &clients.FieldError{Field: "name"}
	}
	return f.client(clientOK), nil
}

func (f *fakeClients) Update(_ context.Context, _ policy.InternalScope, _ audit.Actor, cid id.ID, version uint32, in clients.ClientInput) (clients.Client, error) {
	f.note("update " + in.Name)
	if err := f.check(cid, version); err != nil {
		return clients.Client{}, err
	}
	c := f.client(cid)
	c.Version++
	return c, nil
}

func (f *fakeClients) Delete(_ context.Context, _ policy.InternalScope, _ audit.Actor, cid id.ID, version uint32) error {
	f.note("delete")
	return f.check(cid, version)
}

func (f *fakeClients) CreateContact(_ context.Context, _ policy.InternalScope, _ audit.Actor, cid id.ID, in clients.ContactInput) (clients.Contact, error) {
	f.note("create contact " + in.Name + "|" + in.Title + "|" + in.Email + "|" + in.Phone + "|" + in.Notes)
	if cid == clientMissing {
		return clients.Contact{}, clients.ErrNotFound
	}
	if in.Email == "taken@acme.test" {
		return clients.Contact{}, clients.ErrEmailTaken
	}
	return f.client(cid).Contacts[1], nil
}

func (f *fakeClients) UpdateContact(_ context.Context, _ policy.InternalScope, _ audit.Actor, cid, _ id.ID, version uint32, _ clients.ContactInput) (clients.Contact, error) {
	f.note("update contact")
	if err := f.check(cid, version); err != nil {
		return clients.Contact{}, err
	}
	return f.client(cid).Contacts[0], nil
}

func (f *fakeClients) DeleteContact(_ context.Context, _ policy.InternalScope, _ audit.Actor, cid, _ id.ID, version uint32) error {
	f.note("delete contact")
	return f.check(cid, version)
}

type clientsEnv struct {
	*authEnv
	clients *fakeClients
}

func newClientsEnv(t *testing.T) *clientsEnv {
	t.Helper()
	fake := newFakeAuth()
	fake.sessions[tokenPentester] = identity.Principal{
		UserID: testUserID, Email: "pete@example.test", Role: identity.RolePentester, State: identity.StateFull,
	}
	fc := &fakeClients{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Clients: fc, SPA: testSPA(),
	})
	return &clientsEnv{authEnv: &authEnv{h: s.Handler(), fake: fake, srv: s}, clients: fc}
}

type clientProblem struct {
	Code  string `json:"code"`
	Field string `json:"field"`
}

// TestClientAccess: reads are open to internal users and scoped (the fake
// shows pentesters only clientOK, without notes); changes are admin-only.
func TestClientAccess(t *testing.T) {
	t.Parallel()

	e := newClientsEnv(t)
	for name, tc := range map[string]struct {
		opts       []reqOpt
		read, edit int
	}{
		"anonymous": {nil, http.StatusUnauthorized, http.StatusUnauthorized},
		"pentester": {[]reqOpt{withCookie(tokenPentester)}, http.StatusOK, http.StatusNotFound},
		"client":    {[]reqOpt{withCookie(tokenClient)}, http.StatusNotFound, http.StatusNotFound},
		"admin":     {[]reqOpt{withCookie(tokenAdmin)}, http.StatusOK, http.StatusCreated},
	} {
		for _, target := range []string{"/api/internal/clients", "/api/internal/clients/" + clientOK.String()} {
			if rec := e.do(t, http.MethodGet, target, "", tc.opts...); rec.Code != tc.read {
				t.Errorf("%s GET %s = %d, want %d", name, target, rec.Code, tc.read)
			}
		}
		if rec := e.do(t, http.MethodPost, "/api/internal/clients", `{"name":"x"}`, tc.opts...); rec.Code != tc.edit {
			t.Errorf("%s POST = %d, want %d", name, rec.Code, tc.edit)
		}
	}

	// Pentesters do not get the internal notes, admins do.
	for token, wantNotes := range map[string]bool{tokenPentester: false, tokenAdmin: true} {
		rec := e.do(t, http.MethodGet, "/api/internal/clients/"+clientOK.String(), "", withCookie(token))
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if _, has := body["notes"]; has != wantNotes {
			t.Errorf("notes present = %v, want %v: %s", has, wantNotes, rec.Body)
		}
	}
	// A client outside the pentester's scope is missing.
	if rec := e.do(t, http.MethodGet, "/api/internal/clients/"+clientPortal.String(), "", withCookie(tokenPentester)); rec.Code != http.StatusNotFound {
		t.Errorf("client outside the scope = %d", rec.Code)
	}
}

func TestClientResponsesCarryETag(t *testing.T) {
	t.Parallel()

	e := newClientsEnv(t)
	base := "/api/internal/clients/" + clientOK.String()
	for _, c := range []struct {
		method, path, body, ifMatch string
		status                      int
		etag                        string
	}{
		{http.MethodGet, base, "", "", http.StatusOK, `"3"`},
		{http.MethodPost, "/api/internal/clients", `{"name":"ACME"}`, "", http.StatusCreated, `"3"`},
		{http.MethodPut, base, `{"name":"ACME"}`, `"3"`, http.StatusOK, `"4"`},
		{http.MethodPost, base + "/contacts", `{"name":"K"}`, "", http.StatusCreated, `"1"`},
		{http.MethodPut, base + "/contacts/" + contactOK.String(), `{"name":"K"}`, `"3"`, http.StatusOK, `"1"`},
	} {
		opts := []reqOpt{withCookie(tokenAdmin)}
		if c.ifMatch != "" {
			opts = append(opts, withHeader("If-Match", c.ifMatch))
		}
		rec := e.do(t, c.method, c.path, c.body, opts...)
		if rec.Code != c.status || rec.Header().Get("ETag") != c.etag {
			t.Errorf("%s %s = %d ETag %q, want %d %q (%s)", c.method, c.path, rec.Code, rec.Header().Get("ETag"), c.status, c.etag, rec.Body)
		}
	}
}

func TestClientRepresentation(t *testing.T) {
	t.Parallel()

	e := newClientsEnv(t)
	rec := e.do(t, http.MethodGet, "/api/internal/clients/"+clientOK.String(), "", withCookie(tokenAdmin))
	var body struct {
		Version  int              `json:"version"`
		Contacts []map[string]any `json:"contacts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Contacts) != 2 {
		t.Fatalf("client = %s (%v)", rec.Body, err)
	}
	if body.Version != fakeVersion || body.Contacts[0]["email"] != "lajos@acme.test" || body.Contacts[0]["portal_access"] != false {
		t.Errorf("client = %s", rec.Body)
	}
	if _, ok := body.Contacts[1]["email"]; ok {
		t.Errorf("a contact without an address must omit email: %v", body.Contacts[1])
	}
	if strings.Contains(rec.Body.String(), "user_id") {
		t.Error("the portal account ID must not be exposed")
	}
}

func TestClientChangesRequireIfMatch(t *testing.T) {
	t.Parallel()

	base := "/api/internal/clients/" + clientOK.String()
	contact := base + "/contacts/" + contactOK.String()
	routes := []struct{ method, path, body string }{
		{http.MethodPut, base, `{"name":"ACME"}`},
		{http.MethodDelete, base, ""},
		{http.MethodPut, contact, `{"name":"K"}`},
		{http.MethodDelete, contact, ""},
	}
	cases := []struct {
		name    string
		ifMatch *string
		status  int
		code    string
	}{
		{"missing", nil, http.StatusPreconditionRequired, codePreconditionRequired},
		{"stale", ptr(`"2"`), http.StatusPreconditionFailed, codeVersionMismatch},
		{"unquoted", ptr(`3`), http.StatusBadRequest, ""},
		{"weak", ptr(`W/"3"`), http.StatusBadRequest, ""},
		{"wildcard", ptr(`*`), http.StatusBadRequest, ""},
		{"list", ptr(`"3", "4"`), http.StatusBadRequest, ""},
		{"zero", ptr(`"0"`), http.StatusBadRequest, ""},
		{"overflow", ptr(`"4294967296"`), http.StatusBadRequest, ""},
		{"empty", ptr(``), http.StatusBadRequest, ""},
	}
	for _, r := range routes {
		for _, c := range cases {
			e := newClientsEnv(t)
			opts := []reqOpt{withCookie(tokenAdmin)}
			if c.ifMatch != nil {
				opts = append(opts, withHeader("If-Match", *c.ifMatch))
			}
			rec := e.do(t, r.method, r.path, r.body, opts...)
			var p clientProblem
			_ = json.Unmarshal(rec.Body.Bytes(), &p)
			if rec.Code != c.status || p.Code != c.code {
				t.Errorf("%s %s, If-Match %s: %d %q, want %d %q (%s)", r.method, r.path, c.name, rec.Code, p.Code, c.status, c.code, rec.Body)
			}
			// Only a well-formed version reaches the service.
			if reached := len(e.clients.calls) > 0; reached != (c.name == "stale") {
				t.Errorf("%s %s, If-Match %s: service reached = %v", r.method, r.path, c.name, reached)
			}
		}
		e := newClientsEnv(t)
		rec := e.do(t, r.method, r.path, r.body, withCookie(tokenAdmin), withHeader("If-Match", `"3"`))
		if rec.Code >= 300 {
			t.Errorf("%s %s with the current version = %d: %s", r.method, r.path, rec.Code, rec.Body)
		}
	}
}

func TestClientErrors(t *testing.T) {
	t.Parallel()

	e := newClientsEnv(t)
	missing := "/api/internal/clients/" + clientMissing.String()
	portal := "/api/internal/clients/" + clientPortal.String()
	cases := []struct {
		name, method, path, body string
		status                   int
		code, field              string
	}{
		{"missing client", http.MethodGet, missing, "", http.StatusNotFound, "", ""},
		{"missing on update", http.MethodPut, missing, `{"name":"x"}`, http.StatusNotFound, "", ""},
		{"contact of missing client", http.MethodPost, missing + "/contacts", `{"name":"x"}`, http.StatusNotFound, "", ""},
		{"invalid field", http.MethodPost, "/api/internal/clients", `{"name":""}`, http.StatusBadRequest, codeInvalidField, "name"},
		{"unknown field", http.MethodPost, "/api/internal/clients", `{"name":"x","version":7}`, http.StatusBadRequest, "", ""},
		{"no name", http.MethodPost, "/api/internal/clients", `{"notes":"x"}`, http.StatusBadRequest, codeInvalidField, "name"},
		{"user link not settable", http.MethodPost, "/api/internal/clients/" + clientOK.String() + "/contacts", `{"name":"x","user_id":"` + testUserID.String() + `"}`, http.StatusBadRequest, "", ""},
		{"email taken", http.MethodPost, "/api/internal/clients/" + clientOK.String() + "/contacts", `{"name":"x","email":"taken@acme.test"}`, http.StatusConflict, codeEmailTaken, "email"},
		{"portal client", http.MethodDelete, portal, "", http.StatusConflict, codePortalAccess, ""},
		{"portal contact", http.MethodDelete, portal + "/contacts/" + contactOK.String(), "", http.StatusConflict, codePortalAccess, ""},
		{"bad contact id", http.MethodDelete, portal + "/contacts/x", "", http.StatusBadRequest, "", ""},
	}
	for _, c := range cases {
		opts := []reqOpt{withCookie(tokenAdmin)}
		if c.method == http.MethodPut || c.method == http.MethodDelete {
			opts = append(opts, withHeader("If-Match", `"3"`))
		}
		rec := e.do(t, c.method, c.path, c.body, opts...)
		var p clientProblem
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if rec.Code != c.status || p.Code != c.code || p.Field != c.field {
			t.Errorf("%s: %d %q %q, want %d %q %q (%s)", c.name, rec.Code, p.Code, p.Field, c.status, c.code, c.field, rec.Body)
		}
	}
}

func TestClientInputPassedThrough(t *testing.T) {
	t.Parallel()

	e := newClientsEnv(t)
	e.do(t, http.MethodPost, "/api/internal/clients", `{"name":" ACME ","notes":"a\nb"}`, withCookie(tokenAdmin))
	e.do(t, http.MethodPost, "/api/internal/clients/"+clientOK.String()+"/contacts",
		`{"name":"K","title":"CISO","email":"K@acme.test","phone":"+36 1","notes":"n"}`, withCookie(tokenAdmin))
	e.do(t, http.MethodPost, "/api/internal/clients/"+clientOK.String()+"/contacts", `{"name":"Only name"}`, withCookie(tokenAdmin))
	want := []string{
		"create " + testUserID.String() + " http  ACME |a\nb",
		"create contact K|CISO|K@acme.test|+36 1|n",
		"create contact Only name||||",
	}
	if strings.Join(e.clients.calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls =\n%q\nwant\n%q", e.clients.calls, want)
	}
}

func ptr(s string) *string { return &s }
