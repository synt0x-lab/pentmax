//go:build integration

package session

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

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
	pool  *sql.DB
	q     *store.Queries
	m     *Manager
	clock *clock
	meta  Meta
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	c := &clock{t: time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)}
	return &env{
		pool: pool, q: store.New(pool), clock: c,
		m:    NewManager(pool, Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 12 * time.Hour}, c.now),
		meta: Meta{ClientIP: "192.0.2.10", UserAgent: "test-agent"},
	}
}

func (e *env) user(t *testing.T, email string, role identity.Role) id.ID {
	t.Helper()
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.q.CreateUser(t.Context(), store.CreateUserParams{
		ID: uid, Email: email, DisplayName: "Test " + email, Role: string(role),
	}); err != nil {
		t.Fatal(err)
	}
	dbtest.AddMFAFactor(t, e.pool, uid)
	return uid
}

// userWithoutMFA creates a user without a second factor.
func (e *env) userWithoutMFA(t *testing.T, email string, mustChange bool) id.ID {
	t.Helper()
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.q.CreateUser(t.Context(), store.CreateUserParams{
		ID: uid, Email: email, DisplayName: "Test " + email, Role: string(identity.RolePentester), MustChangePassword: mustChange,
	}); err != nil {
		t.Fatal(err)
	}
	return uid
}

func (e *env) create(t *testing.T, uid id.ID, state identity.SessionState) string {
	t.Helper()
	a := Partial(time.Time{})
	if state == identity.StateFull {
		a = Full(e.clock.now())
	}
	token, err := e.m.Create(t.Context(), e.q, uid, a, e.meta)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (e *env) valid(t *testing.T, token string) bool {
	t.Helper()
	_, err := e.m.Authenticate(t.Context(), token)
	if err != nil && !errors.Is(err, ErrNoSession) {
		t.Fatal(err)
	}
	return err == nil
}

func TestCreateAndAuthenticate(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	uid := e.user(t, "ada@example.test", identity.RoleAdmin)
	token := e.create(t, uid, identity.StateFull)

	p, err := e.m.Authenticate(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	if p.UserID != uid || p.Role != identity.RoleAdmin || p.State != identity.StateFull || p.Email != "ada@example.test" {
		t.Errorf("principal = %+v", p)
	}

	// Only the SHA-256 of the token is stored.
	rows, err := e.pool.QueryContext(t.Context(), "SELECT token_hash, client_ip, user_agent FROM sessions")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	sum := sha256.Sum256([]byte(token))
	n := 0
	for rows.Next() {
		n++
		var hash []byte
		var ip, ua string
		if err := rows.Scan(&hash, &ip, &ua); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(hash, sum[:]) || bytes.Contains(hash, []byte(token)) {
			t.Error("stored key is not the token hash")
		}
		if ip != "192.0.2.10" || ua != "test-agent" {
			t.Errorf("meta = %q, %q", ip, ua)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d session rows, want 1", n)
	}
}

// TestIdleTimeout covers "idle timeout enforced"; activity extends it.
func TestIdleTimeout(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	token := e.create(t, e.user(t, "idle@example.test", identity.RolePentester), identity.StateFull)

	e.clock.advance(29 * time.Minute)
	if !e.valid(t, token) { // touches last_seen_at
		t.Fatal("session invalid before the idle timeout")
	}
	e.clock.advance(29 * time.Minute)
	if !e.valid(t, token) {
		t.Fatal("activity did not extend the idle timeout")
	}
	e.clock.advance(30*time.Minute + time.Second)
	if e.valid(t, token) {
		t.Fatal("session valid after the idle timeout")
	}
}

// TestAbsoluteTimeout covers "absolute timeout enforced" despite activity.
func TestAbsoluteTimeout(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	token := e.create(t, e.user(t, "abs@example.test", identity.RolePentester), identity.StateFull)
	for elapsed := time.Duration(0); elapsed < 12*time.Hour-20*time.Minute; elapsed += 20 * time.Minute {
		e.clock.advance(20 * time.Minute)
		if !e.valid(t, token) {
			t.Fatalf("session invalid after %s of activity", elapsed+20*time.Minute)
		}
	}
	e.clock.advance(20 * time.Minute)
	if e.valid(t, token) {
		t.Fatal("session valid beyond the absolute timeout")
	}
}

// TestPendingSteps covers the second-factor session states: the step of a
// partial session follows from the user's factors, a full session needs a
// verified second factor, and a session that no longer fits its user's
// factors is rejected.
func TestPendingSteps(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	uid := e.user(t, "mfa@example.test", identity.RoleClient)
	partial := e.create(t, uid, identity.StatePartial)
	p, err := e.m.Authenticate(ctx, partial)
	if err != nil || p.State != identity.StatePartial || p.PendingStep != identity.StepMFAVerification || !p.HasMFA {
		t.Fatalf("partial session = %+v, %v", p, err)
	}

	full, err := e.m.Replace(ctx, e.q, partial, uid, Full(e.clock.now()), e.meta)
	if err != nil {
		t.Fatal(err)
	}
	if full == partial {
		t.Fatal("Replace kept the token; the session ID must rotate")
	}
	if e.valid(t, partial) {
		t.Error("old partial token still valid after Replace")
	}
	p, err = e.m.Authenticate(ctx, full)
	if err != nil || p.State != identity.StateFull || p.PendingStep != identity.StepNone || p.MFAVerifiedAt.IsZero() {
		t.Errorf("replaced session = %+v, %v", p, err)
	}

	// A full session without a verified factor cannot be created.
	if _, err := e.m.Create(ctx, e.q, uid, Full(time.Time{}), e.meta); !errors.Is(err, ErrFullWithoutMFA) {
		t.Errorf("Create(full, no MFA) = %v, want ErrFullWithoutMFA", err)
	}
	// Nor stored: the database refuses it as well.
	if _, err := e.pool.ExecContext(ctx, "UPDATE sessions SET mfa_verified_at = NULL WHERE user_id = ?", uid); err == nil {
		t.Error("the database stored a full session without a verified factor")
	}

	// The factors are gone (administrator's reset): the full session no
	// longer fits and is rejected (fail closed).
	if _, err := e.pool.ExecContext(ctx, "DELETE FROM mfa_totp WHERE user_id = ?", uid); err != nil {
		t.Fatal(err)
	}
	if e.valid(t, full) {
		t.Error("full session accepted for a user without a second factor")
	}

	// Without a factor, a partial session waits for the set-up.
	novice := e.userWithoutMFA(t, "novice@example.test", false)
	tok := e.create(t, novice, identity.StatePartial)
	if p, err := e.m.Authenticate(ctx, tok); err != nil || p.PendingStep != identity.StepMFAEnrolment || p.HasMFA {
		t.Errorf("enrolment session = %+v, %v", p, err)
	}

	// The verified factor moves a partial session on to the password
	// change.
	changer := e.userWithoutMFA(t, "changer@example.test", true)
	dbtest.AddMFAFactor(t, e.pool, changer)
	tok = e.create(t, changer, identity.StatePartial)
	if err := e.m.MarkMFAVerified(ctx, e.q, tok); err != nil {
		t.Fatal(err)
	}
	if p, err := e.m.Authenticate(ctx, tok); err != nil || p.PendingStep != identity.StepPasswordChange || p.MFAVerifiedAt.IsZero() {
		t.Errorf("after MarkMFAVerified = %+v, %v", p, err)
	}

	// A partial session expires after PartialLifetime.
	other := e.create(t, uid, identity.StatePartial)
	e.clock.advance(PartialLifetime + time.Second)
	if e.valid(t, other) {
		t.Error("partial session valid after its lifetime")
	}
}

func TestDeactivatedUserSessionsRejected(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	uid := e.user(t, "gone@example.test", identity.RolePentester)
	token := e.create(t, uid, identity.StateFull)
	if _, err := e.pool.ExecContext(t.Context(), "UPDATE users SET deactivated_at = ? WHERE id = ?", e.clock.now(), uid); err != nil {
		t.Fatal(err)
	}
	if e.valid(t, token) {
		t.Error("session of a deactivated user accepted")
	}
}

func TestRevocation(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	alice := e.user(t, "alice@example.test", identity.RolePentester)
	bob := e.user(t, "bob@example.test", identity.RolePentester)
	a1, a2, a3 := e.create(t, alice, identity.StateFull), e.create(t, alice, identity.StateFull), e.create(t, alice, identity.StateFull)
	b1 := e.create(t, bob, identity.StateFull)

	if err := e.m.Revoke(t.Context(), a1); err != nil {
		t.Fatal(err)
	}
	if e.valid(t, a1) || !e.valid(t, a2) {
		t.Error("Revoke affected the wrong sessions")
	}
	if err := e.m.Revoke(t.Context(), a1); err != nil {
		t.Errorf("second Revoke = %v, want idempotent", err)
	}
	if err := e.m.Revoke(t.Context(), "garbage"); err != nil {
		t.Errorf("Revoke(garbage) = %v", err)
	}

	n, err := RevokeUser(t.Context(), e.q, alice)
	if err != nil || n != 2 {
		t.Errorf("RevokeUser = %d, %v; want 2", n, err)
	}
	if e.valid(t, a2) || e.valid(t, a3) {
		t.Error("RevokeUser left a session")
	}
	if !e.valid(t, b1) {
		t.Error("revoking alice affected bob")
	}
}

func TestDeleteExpired(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	uid := e.user(t, "old@example.test", identity.RolePentester)
	e.create(t, uid, identity.StateFull)
	e.clock.advance(time.Hour)
	fresh := e.create(t, uid, identity.StateFull)

	n, err := e.m.DeleteExpired(t.Context())
	if err != nil || n != 1 {
		t.Errorf("DeleteExpired = %d, %v; want 1 (the idle session)", n, err)
	}
	if !e.valid(t, fresh) {
		t.Error("DeleteExpired removed a valid session")
	}
}
