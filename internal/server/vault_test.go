package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/vault"
)

// vaultCanary is a secret that must never appear in an answer other than a
// reveal.
const vaultCanary = "vault-canary-91c2e4"

// fakeVault answers with the error chosen by the test and records what it
// was given.
type fakeVault struct {
	noVault
	err      error
	in       vault.Input
	version  uint32
	revealed int
}

func (f *fakeVault) Create(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, in vault.Input) (vault.Entry, error) {
	f.in = in
	return scopedVaultEntry(scopedItem), f.err
}

func (f *fakeVault) Update(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32, in vault.Input) (vault.Entry, error) {
	f.in, f.version = in, v
	return scopedVaultEntry(scopedItem), f.err
}

func (f *fakeVault) Delete(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32) error {
	f.version = v
	return f.err
}

func (f *fakeVault) Reveal(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (config.Secret, error) {
	f.revealed++
	if f.err != nil {
		return config.Secret{}, f.err
	}
	return config.NewSecret(vaultCanary), nil
}

func newVaultEnv(t *testing.T) (*authEnv, *fakeVault) {
	t.Helper()
	fake := newFakeAuth()
	admin := func(at time.Time) identity.Principal {
		return identity.Principal{
			UserID: testUserID, Email: "admin@example.test", Role: identity.RoleAdmin,
			State: identity.StateFull, AuthenticatedAt: at, HasMFA: true,
		}
	}
	fake.sessions[tokenAdminFresh] = admin(usersNow.Add(-ReauthWindow + time.Second))
	fake.sessions[tokenAdminStale] = admin(usersNow.Add(-ReauthWindow))
	fv := &fakeVault{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Vault: fv, SPA: testSPA(),
		Now: func() time.Time { return usersNow },
	})
	return &authEnv{h: s.Handler(), fake: fake, srv: s}, fv
}

var vaultBase = "/api/internal/engagements/" + scopedOwn.String() + "/vault"

func TestVaultRevealNeedsRecentAuth(t *testing.T) {
	t.Parallel()
	e, fv := newVaultEnv(t)
	path := vaultBase + "/" + scopedItem.String() + "/reveal"

	rec := e.do(t, http.MethodPost, path, "", withCookie(tokenAdminStale))
	if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusForbidden || p.Code != codeReauthRequired || fv.revealed != 0 {
		t.Fatalf("stale reveal = %d %s, service called %d times", rec.Code, rec.Body, fv.revealed)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("stale reveal Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}

	rec = e.do(t, http.MethodPost, path, "", withCookie(tokenAdminFresh))
	var got internalVaultSecret
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK || got.Secret != vaultCanary {
		t.Fatalf("fresh reveal = %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("reveal Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}

	fv.err = vault.ErrShredded
	rec = e.do(t, http.MethodPost, path, "", withCookie(tokenAdminFresh))
	if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusConflict || p.Code != codeVaultShredded {
		t.Errorf("shredded reveal = %d %s", rec.Code, rec.Body)
	}
}

type internalVaultSecret struct {
	Secret string `json:"secret"`
}

func TestVaultErrorMapping(t *testing.T) {
	t.Parallel()
	one := vaultBase + "/" + scopedItem.String()
	body := `{"label":"Admin","kind":"password","secret":"` + vaultCanary + `"}`
	cases := []struct {
		name, method, path string
		err                error
		status             int
		code, field        string
	}{
		{"invalid", http.MethodPost, vaultBase, &vault.InputError{Field: "secret", Reason: vault.ReasonTooLong}, http.StatusBadRequest, codeInvalidField, "secret"},
		{"too many", http.MethodPost, vaultBase, vault.ErrTooManyEntries, http.StatusConflict, codeTooManyVaultEntries, ""},
		{"state", http.MethodPost, vaultBase, vault.ErrEngagementState, http.StatusConflict, codeEngagementState, ""},
		{"not found", http.MethodPut, one, vault.ErrNotFound, http.StatusNotFound, "", ""},
		{"stale", http.MethodPut, one, vault.ErrVersionMismatch, http.StatusPreconditionFailed, codeVersionMismatch, ""},
		{"team entry", http.MethodPut, one, vault.ErrTeamEntry, http.StatusConflict, codeTeamEntry, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, fv := newVaultEnv(t)
			fv.err = c.err
			rec := e.do(t, c.method, c.path, body, withCookie(tokenAdminFresh), withHeader("If-Match", `"4"`))
			if rec.Code != c.status {
				t.Fatalf("status = %d %s, want %d", rec.Code, rec.Body, c.status)
			}
			var p struct{ Code, Field string }
			if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
			if p.Code != c.code || p.Field != c.field {
				t.Errorf("problem = %+v, want %s/%s", p, c.code, c.field)
			}
			if strings.Contains(rec.Body.String(), vaultCanary) {
				t.Errorf("the error repeats the secret: %s", rec.Body)
			}
		})
	}
}

func TestVaultChanges(t *testing.T) {
	t.Parallel()
	e, fv := newVaultEnv(t)
	one := vaultBase + "/" + scopedItem.String()
	for _, r := range []struct{ method, body string }{
		{http.MethodPut, `{"label":"Admin","kind":"password"}`},
		{http.MethodDelete, ""},
	} {
		if rec := e.do(t, r.method, one, r.body, withCookie(tokenAdminFresh)); rec.Code != http.StatusPreconditionRequired {
			t.Errorf("%s without If-Match = %d", r.method, rec.Code)
		}
	}

	// A new entry: the secret reaches the service wrapped, and the answer
	// describes the entry without it.
	rec := e.do(t, http.MethodPost, vaultBase,
		`{"label":"Admin","kind":"password","username":"admin","secret":"`+vaultCanary+`"}`, withCookie(tokenAdminFresh))
	if rec.Code != http.StatusCreated || rec.Header().Get("ETag") != `"1"` || strings.Contains(rec.Body.String(), vaultCanary) {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if fv.in.Secret == nil || fv.in.Secret.Reveal() != vaultCanary || fv.in.Username != "admin" {
		t.Fatalf("input = %+v", fv.in)
	}
	if strings.Contains(fv.in.Secret.String(), vaultCanary) {
		t.Error("the wrapped secret prints its value")
	}

	// A change without a secret keeps the stored one.
	rec = e.do(t, http.MethodPut, one, `{"label":"Admin","kind":"password"}`, withCookie(tokenAdminFresh), withHeader("If-Match", `"3"`))
	if rec.Code != http.StatusOK || fv.version != 3 || fv.in.Secret != nil {
		t.Errorf("update = %d %s, version %d, secret given %v", rec.Code, rec.Body, fv.version, fv.in.Secret != nil)
	}
	// Unknown members (a misspelt secret field) are refused, not ignored.
	rec = e.do(t, http.MethodPost, vaultBase, `{"label":"Admin","kind":"password","password":"x"}`, withCookie(tokenAdminFresh))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown member = %d", rec.Code)
	}
}
