//go:build integration

package apitoken_test

import (
	"database/sql"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	db    *sql.DB
	q     *store.Queries
	svc   *apitoken.Service
	clock *clock
}

const day = 24 * time.Hour

func newEnv(t *testing.T, maxPerUser int) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	c := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	return &env{
		db: pool, q: store.New(pool), clock: c,
		svc: apitoken.New(apitoken.Options{
			DB: pool, Audit: audittest.New(t, pool, nil, nil), Now: c.now,
			Config: apitoken.Config{DefaultLifetime: 30 * day, MaxLifetime: 90 * day, MaxPerUser: maxPerUser},
		}),
	}
}

// user creates an account and returns its full-session principal.
func (e *env) user(t *testing.T, email string, role identity.Role) identity.Principal {
	t.Helper()
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.q.CreateUser(t.Context(), store.CreateUserParams{ID: uid, Email: email, DisplayName: email, Role: string(role)}); err != nil {
		t.Fatal(err)
	}
	return identity.Principal{UserID: uid, Email: email, Role: role, State: identity.StateFull}
}

func actor(p identity.Principal) audit.Actor {
	return audit.Actor{UserID: p.UserID, Source: audit.SourceHTTP, ClientIP: "192.0.2.10"}
}

func TestTokenLifecycle(t *testing.T) {
	t.Parallel()

	e := newEnv(t, 20)
	ada := e.user(t, "ada@example.test", identity.RoleAdmin)
	created, err := e.svc.Create(t.Context(), actor(ada), ada, apitoken.Input{Name: "CI", Scope: identity.TokenWrite, Days: 7})
	if err != nil {
		t.Fatal(err)
	}
	if created.ExpiresAt.Sub(created.CreatedAt) != 7*day || len(created.Secret) != apitoken.Length {
		t.Fatalf("created = %+v", created.Token)
	}

	// Only the hash is stored.
	var stored []byte
	if err := e.db.QueryRowContext(t.Context(), "SELECT token_hash FROM api_tokens WHERE id = ?", created.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if want, _ := apitoken.Hash(created.Secret); string(stored) != string(want) {
		t.Error("stored value is not the token's hash")
	}

	// The token authenticates as its user, in the token state.
	p, err := e.svc.Authenticate(t.Context(), created.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if p.UserID != ada.UserID || p.Role != identity.RoleAdmin || p.State != identity.StateToken ||
		p.TokenID != created.ID || p.TokenScope != identity.TokenWrite || p.RecentlyAuthenticated(e.clock.now(), time.Hour) {
		t.Errorf("principal = %+v", p)
	}

	// last_used_at is kept to the minute.
	e.clock.advance(90 * time.Second)
	if _, err := e.svc.Authenticate(t.Context(), created.Secret); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.List(t.Context(), ada.UserID)
	if err != nil || len(list) != 1 || list[0].LastUsedAt == nil || list[0].LastUsedAt.Second() != 0 || list[0].Name != "CI" {
		t.Fatalf("list = %+v, %v", list, err)
	}

	// The default lifetime applies without days; out-of-range lifetimes,
	// bad names and scopes are refused.
	def, err := e.svc.Create(t.Context(), actor(ada), ada, apitoken.Input{Name: "default", Scope: identity.TokenRead})
	if err != nil || def.ExpiresAt.Sub(def.CreatedAt) != 30*day {
		t.Errorf("default lifetime: %+v, %v", def.Token, err)
	}
	for _, in := range []apitoken.Input{
		{Name: "n", Scope: identity.TokenRead, Days: 91},
		{Name: "n", Scope: identity.TokenRead, Days: -1},
		{Name: "", Scope: identity.TokenRead},
		{Name: " padded", Scope: identity.TokenRead},
		{Name: "n", Scope: "admin"},
	} {
		var fe *apitoken.FieldError
		if _, err := e.svc.Create(t.Context(), actor(ada), ada, in); !errors.As(err, &fe) {
			t.Errorf("%+v: %v, want a field error", in, err)
		}
	}

	// Expiry: the token stops working and drops out of the list.
	e.clock.advance(7 * day)
	if _, err := e.svc.Authenticate(t.Context(), created.Secret); !errors.Is(err, apitoken.ErrInvalidToken) {
		t.Errorf("expired token: %v", err)
	}
	if list, _ := e.svc.List(t.Context(), ada.UserID); len(list) != 1 || list[0].ID != def.ID {
		t.Errorf("list after expiry = %+v", list)
	}
	if n, err := e.svc.DeleteExpired(t.Context()); err != nil || n != 1 {
		t.Errorf("DeleteExpired = %d, %v", n, err)
	}

	// Revocation by the owner, and the audit trail.
	if err := e.svc.Revoke(t.Context(), actor(ada), ada.UserID, def.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(t.Context(), def.Secret); !errors.Is(err, apitoken.ErrInvalidToken) {
		t.Errorf("revoked token: %v", err)
	}
	if err := e.svc.Revoke(t.Context(), actor(ada), ada.UserID, def.ID); !errors.Is(err, apitoken.ErrNotFound) {
		t.Errorf("second revoke: %v", err)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionTokenRevoke, audit.OutcomeSuccess)
	if !ok || ev.TargetID != ada.UserID || ev.Details[audit.DetailTokenID] != def.ID.String() || ev.Details["by_admin"] != "" {
		t.Errorf("revoke event = %+v", ev)
	}
	ev, ok = audittest.Find(t, e.db, audit.ActionTokenCreate, audit.OutcomeSuccess)
	if !ok || ev.Details["scope"] != "read" || ev.Details["lifetime_days"] != "30" || ev.Details["name"] != "" {
		t.Errorf("create event = %+v", ev)
	}
}

func TestTokensAreTheirOwners(t *testing.T) {
	t.Parallel()

	e := newEnv(t, 20)
	ada := e.user(t, "ada@example.test", identity.RoleAdmin)
	bob := e.user(t, "bob@example.test", identity.RolePentester)
	tok, err := e.svc.Create(t.Context(), actor(bob), bob, apitoken.Input{Name: "bob", Scope: identity.TokenRead})
	if err != nil {
		t.Fatal(err)
	}
	// Another user's token is a missing one, unless an admin revokes it on
	// behalf of its owner.
	if err := e.svc.Revoke(t.Context(), actor(ada), ada.UserID, tok.ID); !errors.Is(err, apitoken.ErrNotFound) {
		t.Errorf("revoke as the wrong owner: %v", err)
	}
	if list, _ := e.svc.List(t.Context(), ada.UserID); len(list) != 0 {
		t.Errorf("ada sees %d tokens", len(list))
	}
	if err := e.svc.Revoke(t.Context(), actor(ada), bob.UserID, tok.ID); err != nil {
		t.Fatal(err)
	}
	ev, _ := audittest.Find(t, e.db, audit.ActionTokenRevoke, audit.OutcomeSuccess)
	if ev.ActorID != ada.UserID || ev.TargetID != bob.UserID || ev.Details["by_admin"] != "true" {
		t.Errorf("admin revoke event = %+v", ev)
	}
	if _, err := e.svc.List(t.Context(), mustNewID(t)); !errors.Is(err, apitoken.ErrNotFound) {
		t.Errorf("list of a missing user: %v", err)
	}
}

func TestTokenLimitsAndEligibility(t *testing.T) {
	t.Parallel()

	e := newEnv(t, 2)
	bob := e.user(t, "bob@example.test", identity.RolePentester)
	for range 2 {
		if _, err := e.svc.Create(t.Context(), actor(bob), bob, apitoken.Input{Name: "t", Scope: identity.TokenRead, Days: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Create(t.Context(), actor(bob), bob, apitoken.Input{Name: "t", Scope: identity.TokenRead}); !errors.Is(err, apitoken.ErrTooMany) {
		t.Errorf("third token: %v", err)
	}
	// Expired tokens do not count.
	e.clock.advance(day)
	if _, err := e.svc.Create(t.Context(), actor(bob), bob, apitoken.Input{Name: "t", Scope: identity.TokenRead}); err != nil {
		t.Errorf("after expiry: %v", err)
	}

	// Clients, partial sessions and tokens cannot create tokens.
	carol := e.user(t, "carol@example.test", identity.RoleClient)
	partial := bob
	partial.State = identity.StatePartial
	asToken := bob
	asToken.State = identity.StateToken
	for _, p := range []identity.Principal{carol, partial, asToken} {
		if _, err := e.svc.Create(t.Context(), actor(p), p, apitoken.Input{Name: "t", Scope: identity.TokenRead}); !errors.Is(err, apitoken.ErrNotAllowed) {
			t.Errorf("%s %s: %v", p.Role, p.State, err)
		}
	}
}

func TestTokensOfDeactivatedAndDemotedUsers(t *testing.T) {
	t.Parallel()

	e := newEnv(t, 20)
	bob := e.user(t, "bob@example.test", identity.RolePentester)
	tok, err := e.svc.Create(t.Context(), actor(bob), bob, apitoken.Input{Name: "t", Scope: identity.TokenWrite})
	if err != nil {
		t.Fatal(err)
	}
	// Second line of defence: the lookup refuses deactivated users and
	// non-internal roles even while the row exists (the user services
	// delete the rows, useradmin's integration test).
	if _, err := e.db.ExecContext(t.Context(), "UPDATE users SET deactivated_at = ? WHERE id = ?", e.clock.now(), bob.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(t.Context(), tok.Secret); !errors.Is(err, apitoken.ErrInvalidToken) {
		t.Errorf("deactivated user's token: %v", err)
	}
	if _, err := e.db.ExecContext(t.Context(), "UPDATE users SET deactivated_at = NULL, role = 'client' WHERE id = ?", bob.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(t.Context(), tok.Secret); !errors.Is(err, apitoken.ErrInvalidToken) {
		t.Errorf("client's token: %v", err)
	}
	if n, err := apitoken.RevokeUser(t.Context(), e.q, bob.UserID); err != nil || n != 1 {
		t.Errorf("RevokeUser = %d, %v", n, err)
	}
}

func mustNewID(t *testing.T) id.ID {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}
