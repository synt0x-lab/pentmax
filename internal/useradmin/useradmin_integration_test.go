//go:build integration

package useradmin_test

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/session"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

const (
	adaPassword  = "violet otter balances 42 teacups"
	bobPassword  = "amber falcon reads 7 quiet maps"
	tempPassword = "copper heron sings 9 old tunes"
)

// recorder is the real audit log of the test database plus readers.
type recorder struct {
	*audit.Log
	t  *testing.T
	db *sql.DB
}

// find returns the last stored event with this action and outcome.
func (r *recorder) find(action, outcome string) (audit.Event, bool) {
	return audittest.Find(r.t, r.db, action, outcome)
}

type env struct {
	svc      *useradmin.Service
	auth     *auth.Service
	sessions *session.Manager
	q        *store.Queries
	audit    *recorder
	// ada is an admin acting through the API; bob is a pentester.
	ada, bob id.ID
	asAda    useradmin.Actor
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	sessions := session.NewManager(pool, session.Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 12 * time.Hour}, time.Now)
	rec := &recorder{Log: audittest.New(t, pool, nil, nil), t: t, db: pool}
	authn := auth.NewService(auth.Options{
		DB: pool, Hasher: auth.NewHasher(), Sessions: sessions,
		Throttle: auth.ThrottleConfig{MaxFailures: 3, Lockout: time.Minute, LockoutMax: 10 * time.Minute},
		Audit:    rec, Log: slog.New(slog.DiscardHandler),
	})
	e := &env{
		svc:  useradmin.New(useradmin.Options{DB: pool, Auth: authn, Audit: rec}),
		auth: authn, sessions: sessions, q: store.New(pool), audit: rec,
	}
	cli := useradmin.Actor{Source: audit.SourceCLI}
	ada, err := e.svc.Create(t.Context(), cli, useradmin.NewUser{
		Email: "ada@example.test", DisplayName: "Ada", Role: identity.RoleAdmin, Password: adaPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.svc.Create(t.Context(), cli, useradmin.NewUser{
		Email: "bob@example.test", DisplayName: "Bob", Role: identity.RolePentester, Password: bobPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.ada, e.bob = ada.ID, bob.ID
	e.asAda = useradmin.Actor{UserID: ada.ID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	return e
}

// signInBob returns a session token for bob or fails the test.
func (e *env) signInBob(t *testing.T) string {
	const email, password = "bob@example.test", bobPassword
	t.Helper()
	res, err := e.auth.SignIn(t.Context(), identity.SurfaceInternal, email, password, session.Meta{ClientIP: "198.51.100.8"})
	if err != nil {
		t.Fatalf("sign-in %s: %v", email, err)
	}
	return res.Token
}

func (e *env) sessionValid(t *testing.T, token string) bool {
	t.Helper()
	_, err := e.sessions.Authenticate(t.Context(), token)
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		t.Fatal(err)
	}
	return err == nil
}

func TestCreateAndList(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	u, err := e.svc.Create(t.Context(), e.asAda, useradmin.NewUser{
		Email: " Carol@Example.TEST", DisplayName: " Carol ", Role: identity.RolePentester,
		Password: tempPassword, Temporary: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "carol@example.test" || u.DisplayName != "Carol" || !u.MustChangePassword || !u.HasPassword || !u.Active() {
		t.Errorf("created = %+v", u)
	}
	ev, ok := e.audit.find(audit.ActionUserCreate, audit.OutcomeSuccess)
	if !ok || ev.ActorID != e.ada || ev.TargetID != u.ID || ev.Source != audit.SourceHTTP || ev.Details["temporary_password"] != "true" {
		t.Errorf("audit = %+v", ev)
	}

	if _, err := e.svc.Create(t.Context(), e.asAda, useradmin.NewUser{
		Email: "carol@example.test", DisplayName: "Carol 2", Role: identity.RoleAdmin, Password: tempPassword,
	}); !errors.Is(err, auth.ErrEmailTaken) {
		t.Errorf("duplicate e-mail: %v", err)
	}
	if _, err := e.svc.Create(t.Context(), e.asAda, useradmin.NewUser{
		Email: "dan@example.test", DisplayName: "Dan", Role: "root", Password: tempPassword,
	}); !errors.Is(err, useradmin.ErrInvalidRole) {
		t.Errorf("invalid role: %v", err)
	}

	users, err := e.svc.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var emails []string
	for _, u := range users {
		emails = append(emails, u.Email)
	}
	if want := []string{"ada@example.test", "bob@example.test", "carol@example.test"}; !slices.Equal(emails, want) {
		t.Errorf("list = %v, want %v", emails, want)
	}

	if uid, err := e.svc.IDByEmail(t.Context(), "BOB@example.test"); err != nil || uid != e.bob {
		t.Errorf("IDByEmail = %v, %v", uid, err)
	}
	if _, err := e.svc.IDByEmail(t.Context(), "nobody@example.test"); !errors.Is(err, useradmin.ErrNotFound) {
		t.Errorf("unknown e-mail: %v", err)
	}
}

// TestPortalAccountsStayOnTheirSurface: administrators cannot create portal
// accounts, and no role change crosses between the internal application
// and the portal. Portal accounts are created from contacts;
// here one is inserted directly.
func TestPortalAccountsStayOnTheirSurface(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	cli := useradmin.Actor{Source: audit.SourceCLI}
	for _, a := range []useradmin.Actor{e.asAda, cli} {
		if _, err := e.svc.Create(t.Context(), a, useradmin.NewUser{
			Email: "carol@client.test", DisplayName: "Carol", Role: identity.RoleClient, Password: tempPassword,
		}); !errors.Is(err, useradmin.ErrPortalRole) {
			t.Errorf("create portal account as %s: %v", a.Source, err)
		}
	}

	prepared, err := e.auth.PrepareUser(t.Context(), auth.NewUser{
		Email: "carol@client.test", DisplayName: "Carol", Role: identity.RoleClient, Password: tempPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.InsertUser(t.Context(), e.q, prepared); err != nil {
		t.Fatal(err)
	}
	carol := prepared.ID()

	admin, pentester, client := identity.RoleAdmin, identity.RolePentester, identity.RoleClient
	for name, c := range map[string]struct {
		target id.ID
		role   *identity.Role
	}{
		"portal to admin":     {carol, &admin},
		"portal to pentester": {carol, &pentester},
		"pentester to portal": {e.bob, &client},
	} {
		if _, err := e.svc.Update(t.Context(), e.asAda, c.target, useradmin.Update{Role: c.role}); !errors.Is(err, useradmin.ErrSurfaceChange) {
			t.Errorf("%s: %v, want ErrSurfaceChange", name, err)
		}
	}
	if ev, ok := e.audit.find(audit.ActionUserUpdate, audit.OutcomeDenied); !ok || ev.Details["reason"] != "surface_change" {
		t.Errorf("denied audit = %+v", ev)
	}
	if u, err := e.svc.Get(t.Context(), carol); err != nil || u.Role != identity.RoleClient {
		t.Errorf("portal account after refused changes = %+v, %v", u, err)
	}

	// Other administration of a portal account still works.
	name := "Carol C."
	if u, err := e.svc.Update(t.Context(), e.asAda, carol, useradmin.Update{DisplayName: &name}); err != nil || u.DisplayName != name {
		t.Errorf("rename portal account = %+v, %v", u, err)
	}
	if _, err := e.svc.Deactivate(t.Context(), e.asAda, carol); err != nil {
		t.Errorf("deactivate portal account: %v", err)
	}
	// Within the internal surface roles still change.
	if u, err := e.svc.Update(t.Context(), e.asAda, e.bob, useradmin.Update{Role: &admin}); err != nil || u.Role != identity.RoleAdmin {
		t.Errorf("promote pentester = %+v, %v", u, err)
	}
}

func TestSelfProtection(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	pentester := identity.RolePentester
	if _, err := e.svc.Deactivate(t.Context(), e.asAda, e.ada); !errors.Is(err, useradmin.ErrSelf) {
		t.Errorf("self deactivate: %v", err)
	}
	if _, err := e.svc.Update(t.Context(), e.asAda, e.ada, useradmin.Update{Role: &pentester}); !errors.Is(err, useradmin.ErrSelf) {
		t.Errorf("self demote: %v", err)
	}
	if _, err := e.svc.SetPassword(t.Context(), e.asAda, e.ada, tempPassword, true); !errors.Is(err, useradmin.ErrSelf) {
		t.Errorf("self set-password: %v", err)
	}
	if ev, ok := e.audit.find(audit.ActionUserSetPassword, audit.OutcomeDenied); !ok || ev.Details["reason"] != "self" {
		t.Errorf("denied audit = %+v", ev)
	}

	// Renaming oneself is fine.
	name := "Ada Lovelace"
	if u, err := e.svc.Update(t.Context(), e.asAda, e.ada, useradmin.Update{DisplayName: &name}); err != nil || u.DisplayName != name {
		t.Errorf("self rename = %+v, %v", u, err)
	}
}

// TestDisplayNameIsData pins the triage of a ZAP "SQL Injection" alert on
// PATCH /users/{id}: the boolean payloads the scanner
// used are stored verbatim and touch no other row. The alert came from
// concurrent scanner requests changing the same user between its
// comparisons.
func TestDisplayNameIsData(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	before, err := e.svc.Get(t.Context(), e.ada)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"John Doe AND 1=1", "John Doe AND 1=2", "John Doe OR 1=1", "John Doe' OR '1'='1", `x"); DROP TABLE users; --`} {
		u, err := e.svc.Update(t.Context(), e.asAda, e.bob, useradmin.Update{DisplayName: &name})
		if err != nil || u.DisplayName != name {
			t.Fatalf("rename to %q = %+v, %v", name, u, err)
		}
		got, err := e.svc.Get(t.Context(), e.bob)
		if err != nil || got.DisplayName != name {
			t.Fatalf("stored name = %q, %v; want %q", got.DisplayName, err, name)
		}
	}
	after, err := e.svc.Get(t.Context(), e.ada)
	if err != nil || after.DisplayName != before.DisplayName {
		t.Errorf("another account changed: %q -> %q (%v)", before.DisplayName, after.DisplayName, err)
	}
}

func TestLastAdminProtection(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	cli := useradmin.Actor{Source: audit.SourceCLI}
	pentester := identity.RolePentester
	if _, err := e.svc.Deactivate(t.Context(), cli, e.ada); !errors.Is(err, useradmin.ErrLastAdmin) {
		t.Errorf("deactivate last admin: %v", err)
	}
	if _, err := e.svc.Update(t.Context(), cli, e.ada, useradmin.Update{Role: &pentester}); !errors.Is(err, useradmin.ErrLastAdmin) {
		t.Errorf("demote last admin: %v", err)
	}
	if ev, ok := e.audit.find(audit.ActionUserUpdate, audit.OutcomeDenied); !ok || ev.Details["reason"] != "last_admin" {
		t.Errorf("denied audit = %+v", ev)
	}

	// A deactivated admin does not count.
	admin := identity.RoleAdmin
	if _, err := e.svc.Update(t.Context(), cli, e.bob, useradmin.Update{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Deactivate(t.Context(), cli, e.bob); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Deactivate(t.Context(), cli, e.ada); !errors.Is(err, useradmin.ErrLastAdmin) {
		t.Errorf("deactivate last active admin: %v", err)
	}
	// Changing a deactivated admin is not restricted.
	if _, err := e.svc.Update(t.Context(), cli, e.bob, useradmin.Update{Role: &pentester}); err != nil {
		t.Errorf("demote deactivated admin: %v", err)
	}
}

// TestLastAdminProtectionConcurrent: two admins remove each other at the
// same time; exactly one change may succeed.
func TestLastAdminProtectionConcurrent(t *testing.T) {
	t.Parallel()

	for _, op := range []string{"deactivate", "demote"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t)
			admin, pentester := identity.RoleAdmin, identity.RolePentester
			if _, err := e.svc.Update(t.Context(), useradmin.Actor{Source: audit.SourceCLI}, e.bob, useradmin.Update{Role: &admin}); err != nil {
				t.Fatal(err)
			}
			asBob := useradmin.Actor{UserID: e.bob, Source: audit.SourceHTTP}

			for round := range 5 {
				var wg sync.WaitGroup
				errs := make([]error, 2)
				for i, pair := range [][2]any{{e.asAda, e.bob}, {asBob, e.ada}} {
					a, target := pair[0].(useradmin.Actor), pair[1].(id.ID)
					wg.Go(func() {
						if op == "deactivate" {
							_, errs[i] = e.svc.Deactivate(t.Context(), a, target)
						} else {
							_, errs[i] = e.svc.Update(t.Context(), a, target, useradmin.Update{Role: &pentester})
						}
					})
				}
				wg.Wait()

				ok := 0
				for _, err := range errs {
					switch {
					case err == nil:
						ok++
					case errors.Is(err, useradmin.ErrLastAdmin), errors.Is(err, useradmin.ErrConflict):
					default:
						t.Fatalf("round %d: unexpected error %v", round, err)
					}
				}
				if ok != 1 {
					t.Fatalf("round %d: %d changes succeeded (%v), want exactly 1", round, ok, errs)
				}
				admins, err := activeAdmins(t, e)
				if err != nil || admins != 1 {
					t.Fatalf("round %d: %d active admins, %v", round, admins, err)
				}

				// Restore both admins for the next round.
				cli := useradmin.Actor{Source: audit.SourceCLI}
				for _, uid := range []id.ID{e.ada, e.bob} {
					if _, err := e.svc.Reactivate(t.Context(), cli, uid); err != nil {
						t.Fatal(err)
					}
					if _, err := e.svc.Update(t.Context(), cli, uid, useradmin.Update{Role: &admin}); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func activeAdmins(t *testing.T, e *env) (int, error) {
	t.Helper()
	users, err := e.svc.List(t.Context())
	n := 0
	for _, u := range users {
		if u.Role == identity.RoleAdmin && u.Active() {
			n++
		}
	}
	return n, err
}

// TestDeactivationEndsSessions covers the acceptance criterion: a
// deactivated user's open session stops working on the next request.
func TestDeactivationEndsSessions(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	token := e.signInBob(t)

	u, err := e.svc.Deactivate(t.Context(), e.asAda, e.bob)
	if err != nil {
		t.Fatal(err)
	}
	if u.Active() {
		t.Error("user still active")
	}
	if e.sessionValid(t, token) {
		t.Error("session survived deactivation")
	}
	if ev, ok := e.audit.find(audit.ActionUserDeactivate, audit.OutcomeSuccess); !ok || ev.Details["sessions_revoked"] != "1" || ev.TargetID != e.bob {
		t.Errorf("audit = %+v", ev)
	}
	if _, err := e.auth.SignIn(t.Context(), identity.SurfaceInternal, "bob@example.test", bobPassword, session.Meta{}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("deactivated sign-in: %v", err)
	}
	// Idempotent.
	if _, err := e.svc.Deactivate(t.Context(), e.asAda, e.bob); err != nil {
		t.Errorf("second deactivate: %v", err)
	}

	// Attempts against a deactivated account are counted and lock it like
	// any other; reactivation starts without that lockout.
	for range 3 {
		_, _ = e.auth.SignIn(t.Context(), identity.SurfaceInternal, "bob@example.test", "a wrong password", session.Meta{})
	}
	if u, err := e.svc.Get(t.Context(), e.bob); err != nil || u.LockedUntil == nil {
		t.Fatalf("deactivated account not locked after failures: %+v, %v", u, err)
	}
	if u, err := e.svc.Reactivate(t.Context(), e.asAda, e.bob); err != nil || !u.Active() || u.LockedUntil != nil || u.FailedLogins != 0 {
		t.Fatalf("reactivate = %+v, %v", u, err)
	}
	e.signInBob(t)
}

// TestAccountEventsRevokeAPITokens: every event that ends all of a user's
// sessions ends the user's API tokens too, in the same
// transaction, and says so in its audit event.
func TestAccountEventsRevokeAPITokens(t *testing.T) {
	t.Parallel()

	admin := identity.RoleAdmin
	for _, c := range []struct {
		name   string
		action string
		run    func(t *testing.T, e *env) error
	}{
		{"deactivation", audit.ActionUserDeactivate, func(t *testing.T, e *env) error {
			_, err := e.svc.Deactivate(t.Context(), e.asAda, e.bob)
			return err
		}},
		{"role change", audit.ActionUserUpdate, func(t *testing.T, e *env) error {
			_, err := e.svc.Update(t.Context(), e.asAda, e.bob, useradmin.Update{Role: &admin})
			return err
		}},
		{"password reset", audit.ActionUserSetPassword, func(t *testing.T, e *env) error {
			_, err := e.svc.SetPassword(t.Context(), e.asAda, e.bob, tempPassword, true)
			return err
		}},
		{"MFA reset", audit.ActionUserMFAReset, func(t *testing.T, e *env) error {
			_, err := e.svc.ResetMFA(t.Context(), e.asAda, e.bob)
			return err
		}},
		{"removal", audit.ActionUserRemove, func(t *testing.T, e *env) error {
			if _, err := e.svc.Deactivate(t.Context(), e.asAda, e.bob); err != nil {
				return err
			}
			// Deactivation revoked the first; a row that is still there
			// (stored concurrently, say) goes with the account.
			addAPIToken(t, e, e.bob)
			_, err := e.svc.Remove(t.Context(), e.asAda, e.bob, "bob@example.test")
			return err
		}},
		// The own password change: auth.TestChangeOwnPasswordRevokesOtherSessions.
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			addAPIToken(t, e, e.bob)
			addAPIToken(t, e, e.ada) // another user's token stays
			if err := c.run(t, e); err != nil {
				t.Fatal(err)
			}
			if n := countAPITokens(t, e, e.bob); n != 0 {
				t.Errorf("%d tokens survived", n)
			}
			if n := countAPITokens(t, e, e.ada); n != 1 {
				t.Errorf("another user's token was revoked (%d left)", n)
			}
			if ev, ok := e.audit.find(c.action, audit.OutcomeSuccess); !ok || ev.Details["tokens_revoked"] != "1" {
				t.Errorf("audit = %+v", ev)
			}
		})
	}
}

// addAPIToken stores a token of uid directly; the token service has its
// own tests.
func addAPIToken(t *testing.T, e *env, uid id.ID) {
	t.Helper()
	tid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(tid.String()))
	now := time.Now().UTC()
	if err := e.q.CreateAPIToken(t.Context(), store.CreateAPITokenParams{
		ID: tid, UserID: uid, TokenHash: hash[:], Name: "t", Scope: string(identity.TokenWrite),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

func countAPITokens(t *testing.T, e *env, uid id.ID) int64 {
	t.Helper()
	n, err := e.q.CountActiveAPITokens(t.Context(), store.CountActiveAPITokensParams{UserID: uid, Now: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRoleChangeEndsSessions(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	token := e.signInBob(t)
	name := "Robert"
	if _, err := e.svc.Update(t.Context(), e.asAda, e.bob, useradmin.Update{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	if !e.sessionValid(t, token) {
		t.Fatal("a rename revoked the session")
	}

	admin := identity.RoleAdmin
	u, err := e.svc.Update(t.Context(), e.asAda, e.bob, useradmin.Update{Role: &admin})
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != identity.RoleAdmin || u.DisplayName != name {
		t.Errorf("updated = %+v", u)
	}
	if e.sessionValid(t, token) {
		t.Error("session survived the role change")
	}
	if ev, ok := e.audit.find(audit.ActionUserUpdate, audit.OutcomeSuccess); !ok || ev.Details["role_from"] != "pentester" || ev.Details["role_to"] != "admin" {
		t.Errorf("audit = %+v", ev)
	}
}

func TestSetPasswordRecoversAccount(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	token := e.signInBob(t)
	for range 3 {
		_, _ = e.auth.SignIn(t.Context(), identity.SurfaceInternal, "bob@example.test", "a wrong password", session.Meta{})
	}
	if u, _ := e.svc.Get(t.Context(), e.bob); u.LockedUntil == nil || u.FailedLogins != 3 {
		t.Fatalf("not locked: %+v", u)
	}

	var pe *auth.PolicyError
	if _, err := e.svc.SetPassword(t.Context(), e.asAda, e.bob, "short", true); !errors.As(err, &pe) {
		t.Errorf("weak password: %v", err)
	}

	u, err := e.svc.SetPassword(t.Context(), e.asAda, e.bob, tempPassword, true)
	if err != nil {
		t.Fatal(err)
	}
	if u.LockedUntil != nil || u.FailedLogins != 0 || !u.MustChangePassword {
		t.Errorf("after set-password: %+v", u)
	}
	if e.sessionValid(t, token) {
		t.Error("session survived set-password")
	}
	if ev, ok := e.audit.find(audit.ActionUserSetPassword, audit.OutcomeSuccess); !ok || ev.Details["sessions_revoked"] != "1" || ev.Details["temporary"] != "true" {
		t.Errorf("audit = %+v", ev)
	}

	res, err := e.auth.SignIn(t.Context(), identity.SurfaceInternal, "bob@example.test", tempPassword, session.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Principal.State != identity.StatePartial || !res.Principal.PasswordChangeRequired {
		t.Errorf("sign-in with temporary password = %+v", res.Principal)
	}
}

func TestUnlock(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	for range 3 {
		_, _ = e.auth.SignIn(t.Context(), identity.SurfaceInternal, "bob@example.test", "a wrong password", session.Meta{})
	}
	u, err := e.svc.Unlock(t.Context(), e.asAda, e.bob)
	if err != nil {
		t.Fatal(err)
	}
	if u.LockedUntil != nil || u.FailedLogins != 0 {
		t.Errorf("after unlock: %+v", u)
	}
	e.signInBob(t)
	if _, ok := e.audit.find(audit.ActionUserUnlock, audit.OutcomeSuccess); !ok {
		t.Error("no unlock audit event")
	}
	unknown, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Unlock(t.Context(), e.asAda, unknown); !errors.Is(err, useradmin.ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
}

// TestResetMFA: an admin removes the second factors of another user;
// the user's sessions end, the next sign-in asks for a new
// factor, and the reset is audited. The own factors cannot be reset here.
func TestResetMFA(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	dbtest.AddMFAFactor(t, e.audit.db, e.bob)
	if u, err := e.svc.Get(t.Context(), e.bob); err != nil || !u.HasMFA {
		t.Fatalf("before the reset: %+v, %v", u, err)
	}
	res, err := e.auth.SignIn(t.Context(), identity.SurfaceInternal, "bob@example.test", bobPassword, session.Meta{})
	if err != nil || res.Principal.PendingStep != identity.StepMFAVerification {
		t.Fatalf("sign-in with a factor = %+v, %v", res.Principal, err)
	}

	u, err := e.svc.ResetMFA(t.Context(), e.asAda, e.bob)
	if err != nil {
		t.Fatal(err)
	}
	if u.HasMFA {
		t.Error("the factor survived the reset")
	}
	if e.sessionValid(t, res.Token) {
		t.Error("the session survived the reset")
	}
	ev, ok := e.audit.find(audit.ActionUserMFAReset, audit.OutcomeSuccess)
	if !ok || ev.TargetID != e.bob || ev.ActorID != e.ada || ev.Details["totp"] != "1" || ev.Details["sessions_revoked"] != "1" {
		t.Errorf("audit = %+v", ev)
	}
	res, err = e.auth.SignIn(t.Context(), identity.SurfaceInternal, "bob@example.test", bobPassword, session.Meta{})
	if err != nil || res.Principal.PendingStep != identity.StepMFAEnrolment {
		t.Errorf("sign-in after the reset = %+v, %v", res.Principal, err)
	}

	if _, err := e.svc.ResetMFA(t.Context(), e.asAda, e.ada); !errors.Is(err, useradmin.ErrSelf) {
		t.Errorf("own reset: %v", err)
	}
	if _, ok := e.audit.find(audit.ActionUserMFAReset, audit.OutcomeDenied); !ok {
		t.Error("the refused own reset was not audited")
	}
	unknown, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResetMFA(t.Context(), e.asAda, unknown); !errors.Is(err, useradmin.ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
}

// TestChangeWithoutAuditIsRolledBack covers the audit log's fail-closed rule: if
// the audit event of a change cannot be written, the change does not happen.
func TestChangeWithoutAuditIsRolledBack(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	before := audittest.Records(t, e.audit.db)
	// An over-long client address makes the audit write fail after the
	// change itself succeeded inside the transaction.
	broken := e.asAda
	broken.ClientIP = strings.Repeat("9", 46)

	if _, err := e.svc.Create(t.Context(), broken, useradmin.NewUser{
		Email: "eve@example.test", DisplayName: "Eve", Role: identity.RolePentester, Password: tempPassword,
	}); err == nil {
		t.Fatal("create succeeded without an audit record")
	}
	if _, err := e.svc.IDByEmail(t.Context(), "eve@example.test"); !errors.Is(err, useradmin.ErrNotFound) {
		t.Errorf("user exists after the audit write failed: %v", err)
	}

	token := e.signInBob(t)
	if _, err := e.svc.Deactivate(t.Context(), broken, e.bob); err == nil {
		t.Fatal("deactivate succeeded without an audit record")
	}
	if u, _ := e.svc.Get(t.Context(), e.bob); !u.Active() || !e.sessionValid(t, token) {
		t.Error("deactivation took effect although its audit write failed")
	}

	after := audittest.Records(t, e.audit.db)
	if len(after) != len(before)+1 { // only bob's sign-in
		t.Errorf("chain grew by %d events, want 1 (the sign-in)", len(after)-len(before))
	}
	audittest.Verify(t, e.audit.db)
}

// TestNoDefaultCredentials: a freshly migrated database has no account at
// all, and no migration creates one (security baseline: no default
// credentials; the first admin is created with `pentmax admin create`).
func TestNoDefaultCredentials(t *testing.T) {
	t.Parallel()

	pool := mysqlServer.AppDB(t)
	var n int
	if err := pool.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("fresh database has %d users, want 0", n)
	}

	files, err := filepath.Glob(filepath.Join("..", "db", "migrations", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}
	insert := regexp.MustCompile(`(?i)\b(insert|replace)\s+(into\s+)?` + "`?" + `users\b`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if insert.Match(b) {
			t.Errorf("%s inserts into users", filepath.Base(f))
		}
	}
}

func TestRemove(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	token := e.signInBob(t)

	// Bob owns an engagement and is on another one's team.
	cid, eid, other := mustID(t), mustID(t), mustID(t)
	if err := e.q.CreateClient(ctx, store.CreateClientParams{ID: cid, Name: "ACME"}); err != nil {
		t.Fatal(err)
	}
	for _, en := range []struct{ id, owner id.ID }{{eid, e.bob}, {other, e.ada}} {
		if err := e.q.CreateEngagement(ctx, store.CreateEngagementParams{
			ID: en.id, ClientID: id.NullID{ID: cid, Valid: true}, Name: "E", ReportLocale: "en", OwnerID: en.owner,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.q.AddAssignment(ctx, store.AddAssignmentParams{EngagementID: other, UserID: e.bob}); err != nil {
		t.Fatal(err)
	}

	// Refusals change nothing and are audited with a reason.
	for _, c := range []struct {
		uid     id.ID
		confirm string
		want    error
		reason  string
	}{
		{e.ada, "ada@example.test", useradmin.ErrSelf, "self"},
		{e.bob, "someone@example.test", useradmin.ErrConfirmation, "confirmation"},
		{e.bob, " BOB@example.test ", useradmin.ErrActive, "active"},
	} {
		if _, err := e.svc.Remove(ctx, e.asAda, c.uid, c.confirm); !errors.Is(err, c.want) {
			t.Errorf("remove %s: %v, want %v", c.confirm, err, c.want)
		}
		if ev, ok := e.audit.find(audit.ActionUserRemove, audit.OutcomeDenied); !ok || ev.Details["reason"] != c.reason {
			t.Errorf("denied event = %+v", ev)
		}
	}
	if _, err := e.svc.Deactivate(ctx, e.asAda, e.bob); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Remove(ctx, e.asAda, e.bob, "bob@example.test"); !errors.Is(err, useradmin.ErrOwnsEngagements) {
		t.Errorf("owner: %v", err)
	}

	// Another owner: now the account can go.
	pool := e.audit.db
	if _, err := pool.ExecContext(ctx, "UPDATE engagements SET owner_id = ? WHERE id = ?", e.ada, eid); err != nil {
		t.Fatal(err)
	}
	dbtest.AddMFAFactor(t, pool, e.bob)
	u, err := e.svc.Remove(ctx, e.asAda, e.bob, "bob@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if u.RemovedAt == nil || u.Active() || u.HasPassword || u.HasMFA || u.Email != useradmin.RemovedEmail(e.bob) ||
		u.DisplayName != useradmin.RemovedDisplayName {
		t.Errorf("removed = %+v", u)
	}
	if e.sessionValid(t, token) {
		t.Error("the removed account's session still works")
	}
	var assignments int
	if err := pool.QueryRowContext(ctx, "SELECT COUNT(*) FROM engagement_assignments WHERE user_id = ?", e.bob).Scan(&assignments); err != nil || assignments != 0 {
		t.Errorf("assignments = %d, %v", assignments, err)
	}
	ev, ok := e.audit.find(audit.ActionUserRemove, audit.OutcomeSuccess)
	if !ok || ev.TargetID != e.bob || ev.Details["assignments_removed"] != "1" || ev.Details["totp"] != "1" {
		t.Errorf("remove event = %+v", ev)
	}
	for _, r := range audittest.Records(t, pool) {
		if strings.Contains(r.Details, "bob@") {
			t.Errorf("audit details hold the former address: %s", r.Details)
		}
	}

	// A removed account cannot change or be removed again; its address is free.
	if _, err := e.svc.Reactivate(ctx, e.asAda, e.bob); !errors.Is(err, useradmin.ErrRemoved) {
		t.Errorf("reactivate removed: %v", err)
	}
	if _, err := e.svc.Remove(ctx, e.asAda, e.bob, useradmin.RemovedEmail(e.bob)); !errors.Is(err, useradmin.ErrRemoved) {
		t.Errorf("remove twice: %v", err)
	}
	if _, err := e.auth.SignIn(ctx, identity.SurfaceInternal, "bob@example.test", bobPassword, session.Meta{}); err == nil {
		t.Error("the removed account can sign in")
	}
	if _, err := e.svc.Create(ctx, e.asAda, useradmin.NewUser{
		Email: "bob@example.test", DisplayName: "Bob 2", Role: identity.RolePentester, Password: bobPassword,
	}); err != nil {
		t.Errorf("address not free after removal: %v", err)
	}
	if res := audittest.Verify(t, pool); res.Events == 0 {
		t.Error("audit chain is empty")
	}
}

func mustID(t *testing.T) id.ID {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}
