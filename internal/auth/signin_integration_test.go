//go:build integration

package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/mfa/mfatest"
	"github.com/synt0x-lab/pentmax/internal/session"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

const (
	alicePassword = "violet otter balances 42 teacups"
	clientPass    = "amber falcon reads 7 quiet maps"
)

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

// recorder is the real audit log of the test database plus readers.
type recorder struct {
	*audit.Log
	t  *testing.T
	db *sql.DB
}

func (r *recorder) events() []audit.Event { return audittest.Events(r.t, r.db) }

func (r *recorder) last() audit.Event {
	events := r.events()
	if len(events) == 0 {
		r.t.Fatal("no audit events")
	}
	return events[len(events)-1]
}

// createUser inserts an account directly (the audited path is
// useradmin.Service.Create).
func createUser(ctx context.Context, svc *Service, u NewUser) (id.ID, error) {
	p, err := svc.PrepareUser(ctx, u)
	if err != nil {
		return id.ID{}, err
	}
	if err := InsertUser(ctx, svc.q, p); err != nil {
		return id.ID{}, err
	}
	return p.ID(), nil
}

const (
	testRPID   = "pentmax.example.test"
	testOrigin = "https://pentmax.example.test"
)

type env struct {
	svc      *Service
	q        *store.Queries
	sessions *session.Manager
	clock    *clock
	audit    *recorder
	meta     session.Meta
	alice    id.ID
	client   id.ID

	mu sync.Mutex
	// keys are the security keys of enrolled users by e-mail address.
	keys map[string]*mfatest.Authenticator
	// recovery are their recovery codes.
	recovery map[string][]string
}

func newEnv(t *testing.T, h *Hasher) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	c := &clock{t: time.Date(2026, 11, 15, 9, 0, 0, 0, time.UTC)}
	sessions := session.NewManager(pool, session.Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 12 * time.Hour}, c.now)
	rec := &recorder{Log: audittest.New(t, pool, nil, c.now), t: t, db: pool}
	ring, err := mfa.NewKeyring(bytes.Repeat([]byte{3, 1, 4, 1, 5, 9, 2, 6}, 4))
	if err != nil {
		t.Fatal(err)
	}
	factors, err := mfa.NewService(mfa.Options{
		DB: pool, Keys: ring, Issuer: "Pentmax", RPID: testRPID, Origins: []string{testOrigin}, Now: c.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(Options{
		DB: pool, Hasher: h, Sessions: sessions,
		Throttle: ThrottleConfig{MaxFailures: 3, Lockout: time.Minute, LockoutMax: 10 * time.Minute},
		Audit:    rec, MFA: factors, Log: slog.New(slog.DiscardHandler), Now: c.now,
	})
	e := &env{
		svc: svc, q: store.New(pool), sessions: sessions, clock: c, audit: rec,
		meta: session.Meta{ClientIP: "198.51.100.4", UserAgent: "go-test"},
		keys: map[string]*mfatest.Authenticator{}, recovery: map[string][]string{},
	}

	if e.alice, err = createUser(t.Context(), svc, NewUser{
		Email: "  Alice@Example.TEST ", DisplayName: "Alice", Role: identity.RolePentester, Password: alicePassword,
	}); err != nil {
		t.Fatal(err)
	}
	if e.client, err = createUser(t.Context(), svc, NewUser{
		Email: "carol@client.test", DisplayName: "Carol", Role: identity.RoleClient, Password: clientPass,
	}); err != nil {
		t.Fatal(err)
	}
	// A portal account belongs to a client through its contact.
	if _, err := dbtest.LinkPortalUser(t.Context(), pool, e.client); err != nil {
		t.Fatal(err)
	}
	e.enrol(t, identity.SurfaceInternal, "alice@example.test", alicePassword)
	e.enrol(t, identity.SurfacePortal, "carol@client.test", clientPass)
	return e
}

// enrol registers a security key for a user without a second factor, the
// way a user does at the first sign-in, and signs out again.
func (e *env) enrol(t *testing.T, surface identity.Surface, email, password string) {
	t.Helper()
	ctx := t.Context()
	res, err := e.svc.SignIn(ctx, surface, email, password, e.meta)
	if err != nil {
		t.Fatalf("enrol %s: %v", email, err)
	}
	if res.Principal.PendingStep != identity.StepMFAEnrolment {
		t.Fatalf("enrol %s: pending step %q", email, res.Principal.PendingStep)
	}
	key := mfatest.New(testRPID, testOrigin)
	opts, err := e.svc.BeginRegistration(ctx, res.Principal, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := key.Register(opts)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := e.svc.FinishRegistration(ctx, res.Principal, res.Token, "Test key", resp, e.meta)
	if err != nil {
		t.Fatalf("enrol %s: %v", email, err)
	}
	if enrolled.Session == nil || len(enrolled.RecoveryCodes) != 10 {
		t.Fatalf("enrol %s: %+v", email, enrolled)
	}
	p := enrolled.Session.Principal
	if err := e.svc.SignOut(ctx, enrolled.Session.Token, &p, e.meta); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.keys[email], e.recovery[email] = key, enrolled.RecoveryCodes
}

// assertion returns a security key proof of email's key for the session
// of token.
func (e *env) assertion(t *testing.T, p identity.Principal, token, email string) mfa.Proof {
	t.Helper()
	opts, err := e.svc.BeginAssertion(t.Context(), p, token)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	key := e.keys[email]
	e.mu.Unlock()
	resp, err := key.Assert(opts)
	if err != nil {
		t.Fatal(err)
	}
	return mfa.Proof{Method: mfa.MethodWebAuthn, Credential: resp}
}

// signInFull signs alice in with her password and security key.
func (e *env) signInFull(t *testing.T) SignInResult {
	t.Helper()
	const email, password = "alice@example.test", alicePassword
	res, err := e.svc.SignIn(t.Context(), identity.SurfaceInternal, email, password, e.meta)
	if err != nil {
		t.Fatalf("SignIn %s: %v", email, err)
	}
	full, err := e.svc.VerifySecondFactor(t.Context(), res.Principal, res.Token, e.assertion(t, res.Principal, res.Token, email), e.meta)
	if err != nil {
		t.Fatalf("VerifySecondFactor %s: %v", email, err)
	}
	return full
}

func (e *env) signIn(t *testing.T, email, password string) (SignInResult, error) {
	t.Helper()
	res, err := e.svc.SignIn(t.Context(), identity.SurfaceInternal, email, password, e.meta)
	if err != nil && !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("SignIn: unexpected error %v", err)
	}
	return res, err
}

func (e *env) throttle(t *testing.T, uid id.ID) store.GetUserThrottleRow {
	t.Helper()
	row, err := e.q.GetUserThrottle(t.Context(), uid)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func TestSignInSuccessRotatesSession(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	first, err := e.signIn(t, "alice@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	// The password alone yields a partial session.
	if first.Principal.UserID != e.alice || first.Principal.State != identity.StatePartial ||
		first.Principal.PendingStep != identity.StepMFAVerification {
		t.Errorf("principal = %+v", first.Principal)
	}
	// Address matching is case- and whitespace-insensitive.
	second, err := e.signIn(t, " ALICE@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	if first.Token == second.Token {
		t.Error("two sign-ins produced the same session token")
	}
	if _, err := e.sessions.Authenticate(t.Context(), second.Token); err != nil {
		t.Errorf("new session not valid: %v", err)
	}

	ev := e.audit.last()
	if ev.Action != audit.ActionSignIn || ev.Outcome != audit.OutcomeSuccess || ev.ActorID != e.alice || ev.ClientIP != "198.51.100.4" {
		t.Errorf("audit event = %+v", ev)
	}
}

// TestNoUserEnumeration covers the acceptance criterion: unknown,
// wrong-password, locked, deactivated and other-surface accounts all fail
// identically (error value; timing is covered separately).
func TestNoUserEnumeration(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	deactivated := mustCreate(t, e, "dora@example.test", identity.RolePentester)
	if _, err := e.svc.db.ExecContext(t.Context(), "UPDATE users SET deactivated_at = NOW(6) WHERE id = ?", deactivated); err != nil {
		t.Fatal(err)
	}

	cases := map[string][2]string{
		"unknown account":    {"nobody@example.test", alicePassword},
		"wrong password":     {"alice@example.test", "not the password at all"},
		"deactivated":        {"dora@example.test", alicePassword},
		"client on internal": {"carol@client.test", clientPass},
		"invalid email":      {"not-an-email", alicePassword},
	}
	for name, c := range cases {
		res, err := e.signIn(t, c[0], c[1])
		if !errors.Is(err, ErrInvalidCredentials) || res.Token != "" {
			t.Errorf("%s: SignIn = %+v, %v; want ErrInvalidCredentials", name, res, err)
		}
	}

	// Audit events record the real reason internally, never the password.
	for _, ev := range e.audit.events() {
		for k, v := range ev.Details {
			if strings.Contains(v, alicePassword) || strings.Contains(v, clientPass) || strings.Contains(v, "nobody@") {
				t.Errorf("audit detail %s leaks input: %q", k, v)
			}
		}
	}
}

func mustCreate(t *testing.T, e *env, email string, role identity.Role) id.ID {
	t.Helper()
	uid, err := createUser(t.Context(), e.svc, NewUser{Email: email, DisplayName: email, Role: role, Password: alicePassword})
	if err != nil {
		t.Fatal(err)
	}
	return uid
}

// TestSignInTimingDoesNotRevealAccounts compares the response time for an
// unknown address with that of existing accounts, using the production
// Argon2id parameters, for unlocked and for locked identifiers.
//
// Every path performs one Argon2id verification and, unless the identifier
// is locked, one counted failure with a commit. The commit was
// missing on the unknown path until 2026-11: a stable ~50 ms difference on
// Docker Desktop, which the old test (all unknown attempts first, then all
// known ones, loose threshold) usually let pass and failed only under load.
//
// Measurement: the identifiers are measured alternately in rotating order,
// and the statistic is the median of the per-round (paired) differences,
// so that load drift cancels out. The test is deliberately not parallel:
// the other tests of this package share its MySQL server, and their
// commits made single runs differ by over 100 ms in either direction.
//
// It is skipped under the race detector and runs alone instead (`task
// test:integration` runs it in a second step, without -race and without
// other packages): on a 4-vCPU CI runner, -race and three other packages
// running at the same time made a sign-in take 0.5–1.5 s, and the paired
// differences reached 230 ms in random directions, with no account
// consistently slower or faster.
func TestSignInTimingDoesNotRevealAccounts(t *testing.T) {
	if raceEnabled {
		t.Skip("timing is not comparable under the race detector; task test:integration runs this test alone without -race")
	}
	e := newEnv(t, NewHasher())
	dora := mustCreate(t, e, "dora@example.test", identity.RolePentester)
	if _, err := e.svc.db.ExecContext(t.Context(), "UPDATE users SET deactivated_at = NOW(6) WHERE id = ?", dora); err != nil {
		t.Fatal(err)
	}
	e.svc.hasher.VerifyDummy(t.Context(), "warm-up") // initializes the dummy hash

	const rounds = 15
	median := func(ds []time.Duration) time.Duration {
		s := slices.Clone(ds)
		slices.Sort(s)
		return s[len(s)/2]
	}
	compare := func(name string, emails []string, unlock bool) {
		t.Helper()
		ds := make([][]time.Duration, len(emails))
		for i := range rounds {
			if unlock {
				e.clock.advance(time.Hour) // every lockout has ended
			}
			for j := range emails {
				k := (i + j) % len(emails) // rotate the order every round
				start := time.Now()
				_, _ = e.signIn(t, emails[k], "definitely wrong password")
				ds[k] = append(ds[k], time.Since(start))
			}
		}
		base := median(ds[0])
		for k := 1; k < len(emails); k++ {
			paired := make([]time.Duration, rounds)
			for i := range rounds {
				paired[i] = ds[k][i] - ds[0][i]
			}
			diff := median(paired).Abs()
			t.Logf("%s: median %s %s, %s %s; median paired diff %s",
				name, emails[0], base, emails[k], median(ds[k]), diff)
			if diff > max(20*time.Millisecond, base/8) {
				t.Errorf("%s: timing of %s differs from an unknown address by %s", name, emails[k], diff)
			}
		}
	}

	emails := []string{"nobody@example.test", "alice@example.test", "dora@example.test"}
	compare("unlocked", emails, true)

	// Lock all three (MaxFailures = 3), then compare attempts that are
	// refused without counting.
	for range 3 {
		for _, email := range emails {
			_, _ = e.signIn(t, email, "definitely wrong password")
		}
	}
	compare("locked", emails, false)
}

// TestUnknownAddressesAreThrottledLikeAccounts: an address without an
// account is counted and locked exactly like an account, and
// the table stores only a keyed MAC of it.
func TestUnknownAddressesAreThrottledLikeAccounts(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	const email = "nobody@example.test"
	state := func() (failures uint32, locked bool, n int) {
		t.Helper()
		if err := e.svc.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM signin_unknown_attempts").Scan(&n); err != nil {
			t.Fatal(err)
		}
		row, err := e.q.GetUnknownSignInThrottle(t.Context(), e.svc.unknownMAC(email))
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, n
		}
		if err != nil {
			t.Fatal(err)
		}
		return row.FailedLogins, row.LockedUntil.Valid && row.LockedUntil.Time.After(e.clock.now()), n
	}

	// Existing accounts never create rows.
	_, _ = e.signIn(t, "alice@example.test", "a wrong password")
	if _, _, n := state(); n != 0 {
		t.Fatalf("%d rows after a failure of an existing account", n)
	}

	for i := range 3 { // MaxFailures = 3
		_, _ = e.signIn(t, " NOBODY@example.test ", "a wrong password") // normalized
		failures, locked, _ := state()
		if failures != uint32(i+1) || locked != (i == 2) {
			t.Fatalf("after %d attempts: failures %d, locked %v", i+1, failures, locked)
		}
	}
	// Locked: not counted, like a locked account.
	_, _ = e.signIn(t, email, "a wrong password")
	if failures, locked, _ := state(); failures != 3 || !locked {
		t.Errorf("attempt during lockout: failures %d, locked %v", failures, locked)
	}
	if ev := e.audit.last(); ev.Details["reason"] != "unknown_account" || !ev.ActorID.IsZero() {
		t.Errorf("audit event = %+v", ev)
	}
	// After the lockout the next failure counts and locks again (backoff).
	e.clock.advance(time.Hour)
	_, _ = e.signIn(t, email, "a wrong password")
	if failures, locked, _ := state(); failures != 4 || !locked {
		t.Errorf("after lockout: failures %d, locked %v", failures, locked)
	}

	// The stored key is a 32-byte MAC, not the address or its plain hash.
	var mac []byte
	if err := e.svc.db.QueryRowContext(t.Context(), "SELECT email_mac FROM signin_unknown_attempts").Scan(&mac); err != nil {
		t.Fatal(err)
	}
	plain := sha256.Sum256([]byte(email))
	if len(mac) != 32 || bytes.Equal(mac, plain[:]) || bytes.Contains(mac, []byte("nobody")) {
		t.Errorf("email_mac = %x", mac)
	}
	// Another service instance (process) has another key.
	other := NewService(Options{DB: e.svc.db, Hasher: e.svc.hasher, Audit: e.audit, Log: e.svc.log})
	if bytes.Equal(other.unknownMAC(email), mac) {
		t.Error("the MAC key is not per process")
	}
}

// TestDeactivatedAccountsAreCounted: attempts against a deactivated
// account are counted and locked like any other, so its state is not
// visible in timing or lockout behavior.
func TestDeactivatedAccountsAreCounted(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	dora := mustCreate(t, e, "dora@example.test", identity.RolePentester)
	if _, err := e.svc.db.ExecContext(t.Context(), "UPDATE users SET deactivated_at = NOW(6) WHERE id = ?", dora); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := e.signIn(t, "dora@example.test", alicePassword); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("deactivated sign-in: %v", err)
		}
	}
	if th := e.throttle(t, dora); th.FailedLogins != 3 || !th.LockedUntil.Valid {
		t.Errorf("throttle = %+v, want counted and locked", th)
	}
	if ev := e.audit.last(); ev.Details["reason"] != "deactivated" || ev.Outcome != audit.OutcomeDenied {
		t.Errorf("audit event = %+v", ev)
	}
	// While locked the reason stays "deactivated" and nothing is counted.
	_, _ = e.signIn(t, "dora@example.test", alicePassword)
	if ev := e.audit.last(); ev.Details["reason"] != "deactivated" {
		t.Errorf("locked deactivated reason = %q", ev.Details["reason"])
	}
	if th := e.throttle(t, dora); th.FailedLogins != 3 {
		t.Errorf("attempt during lockout counted: %d", th.FailedLogins)
	}
}

func TestDeleteStaleUnknownAttempts(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	for range 5 { // locked after 3; the rest are refused
		_, _ = e.signIn(t, "old@example.test", "a wrong password")
	}
	e.clock.advance(20 * time.Hour)
	_, _ = e.signIn(t, "recent@example.test", "a wrong password")

	if n, err := e.svc.DeleteStaleUnknownAttempts(t.Context()); err != nil || n != 0 {
		t.Fatalf("within retention: deleted %d, %v", n, err)
	}
	e.clock.advance(5 * time.Hour) // old: 25 h, recent: 5 h
	if n, err := e.svc.DeleteStaleUnknownAttempts(t.Context()); err != nil || n != 1 {
		t.Fatalf("after retention: deleted %d, %v; want 1", n, err)
	}
	if _, err := e.q.GetUnknownSignInThrottle(t.Context(), e.svc.unknownMAC("recent@example.test")); err != nil {
		t.Errorf("recent row deleted: %v", err)
	}
}

// TestAccountLockout covers "throttling triggers at configured limits" for
// the per-account lockout, including exponential backoff and reset.
func TestAccountLockout(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	for i := range 3 {
		if _, err := e.signIn(t, "alice@example.test", "wrong password number one"); err == nil {
			t.Fatalf("attempt %d succeeded", i+1)
		}
	}
	th := e.throttle(t, e.alice)
	if th.FailedLogins != 3 || !th.LockedUntil.Valid || !th.LockedUntil.Time.Equal(e.clock.now().Add(time.Minute)) {
		t.Fatalf("after 3 failures: %+v, want locked for 1m", th)
	}
	if ev := e.audit.last(); ev.Details["reason"] != "wrong_password" {
		t.Errorf("last event reason = %q", ev.Details["reason"])
	}

	// While locked, even the correct password fails, and is not counted.
	if _, err := e.signIn(t, "alice@example.test", alicePassword); err == nil {
		t.Fatal("correct password accepted while locked")
	}
	if ev := e.audit.last(); ev.Details["reason"] != "locked" || ev.Outcome != audit.OutcomeDenied {
		t.Errorf("locked attempt event = %+v", ev)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 3 {
		t.Errorf("attempt during lockout was counted: %d", th.FailedLogins)
	}

	// After the lockout, every further failure locks again, doubling.
	e.clock.advance(time.Minute + time.Second)
	_, _ = e.signIn(t, "alice@example.test", "wrong again")
	if th := e.throttle(t, e.alice); !th.LockedUntil.Time.Equal(e.clock.now().Add(2 * time.Minute)) {
		t.Errorf("second lockout until %v, want +2m", th.LockedUntil.Time)
	}
	e.clock.advance(2*time.Minute + time.Second)
	for range 5 {
		_, _ = e.signIn(t, "alice@example.test", "wrong again")
		e.clock.advance(time.Hour)
	}
	if got := e.svc.lockoutFor(20); got != 10*time.Minute {
		t.Errorf("lockout is not capped: %s", got)
	}

	// A correct password after the lockout succeeds; the second factor
	// completes the sign-in and resets the state.
	e.signInFull(t)
	if th := e.throttle(t, e.alice); th.FailedLogins != 0 || th.LockedUntil.Valid {
		t.Errorf("throttle not reset: %+v", th)
	}
}

// TestParallelGuessesCannotOvertakeLockout fires concurrent wrong attempts:
// the row lock serializes them, so no more than MaxFailures passwords are
// ever checked before the account is locked.
func TestParallelGuessesCannotOvertakeLockout(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	before := audittest.Verify(t, e.audit.db).Events
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			_, _ = e.svc.SignIn(context.Background(), identity.SurfaceInternal, "alice@example.test", "parallel wrong guess", e.meta)
		})
	}
	wg.Wait()

	checked := 0
	for _, ev := range e.audit.events() {
		if ev.Details["reason"] == "wrong_password" {
			checked++
		}
	}
	if checked != 3 {
		t.Errorf("%d passwords were checked, want exactly MaxFailures (3)", checked)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 3 || !th.LockedUntil.Valid {
		t.Errorf("throttle = %+v, want 3 failures and locked", th)
	}
	// Twelve concurrent writers still form one unbroken chain.
	if res := audittest.Verify(t, e.audit.db); res.Events != before+12 {
		t.Errorf("chain has %d events, want %d", res.Events, before+12)
	}
}

func TestWrongSurfaceResetsCounterWithoutSession(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	_, _ = e.signIn(t, "carol@client.test", "wrong")
	if _, err := e.signIn(t, "carol@client.test", clientPass); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("client signed in on the internal surface: %v", err)
	}
	if th := e.throttle(t, e.client); th.FailedLogins != 0 {
		t.Errorf("correct password did not reset the counter: %+v", th)
	}
	if ev := e.audit.last(); ev.Details["reason"] != "wrong_surface" {
		t.Errorf("event = %+v", ev)
	}

	res, err := e.svc.SignIn(t.Context(), identity.SurfacePortal, "carol@client.test", clientPass, e.meta)
	if err != nil || res.Principal.Role != identity.RoleClient {
		t.Errorf("portal sign-in = %+v, %v", res, err)
	}
}

// TestPortalAccountWithoutClientCannotSignIn: a portal account that is not
// linked to a client contact belongs to no client and is refused even with
// the correct password; the attempt is counted like any other.
func TestPortalAccountWithoutClientCannotSignIn(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	orphan := mustCreate(t, e, "orphan@client.test", identity.RoleClient)
	res, err := e.svc.SignIn(t.Context(), identity.SurfacePortal, "orphan@client.test", alicePassword, e.meta)
	if !errors.Is(err, ErrInvalidCredentials) || res.Token != "" {
		t.Fatalf("unlinked portal account signed in: %+v, %v", res, err)
	}
	if ev := e.audit.last(); ev.Details["reason"] != "no_client" || ev.Outcome != audit.OutcomeDenied || ev.ActorID != orphan {
		t.Errorf("audit event = %+v", ev)
	}
	if th := e.throttle(t, orphan); th.FailedLogins != 1 {
		t.Errorf("attempt not counted: %+v", th)
	}

	// Linked, the same account signs in.
	if _, err := dbtest.LinkPortalUser(t.Context(), e.svc.db, orphan); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SignIn(t.Context(), identity.SurfacePortal, "orphan@client.test", alicePassword, e.meta); err != nil {
		t.Errorf("linked portal account: %v", err)
	}
}

func TestOutdatedHashIsUpgraded(t *testing.T) {
	t.Parallel()

	old := newHasher(argonParams{memoryKiB: 32, time: 1, threads: 1, keyLen: 32, saltLen: 16})
	e := newEnv(t, old)
	e.svc.hasher = newHasher(fastParams)

	if _, err := e.signIn(t, "alice@example.test", alicePassword); err != nil {
		t.Fatal(err)
	}
	var hash string
	if err := e.svc.db.QueryRowContext(t.Context(), "SELECT password_hash FROM users WHERE id = ?", e.alice).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hash, "m=64,t=1,p=1") {
		t.Errorf("hash not upgraded: %s", hash)
	}
	if _, err := e.signIn(t, "alice@example.test", alicePassword); err != nil {
		t.Errorf("sign-in with upgraded hash failed: %v", err)
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	res, err := e.signIn(t, "alice@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	p := res.Principal
	if err := e.svc.SignOut(t.Context(), res.Token, &p, e.meta); err != nil {
		t.Fatal(err)
	}
	if _, err := e.sessions.Authenticate(t.Context(), res.Token); !errors.Is(err, session.ErrNoSession) {
		t.Errorf("session valid after sign-out: %v", err)
	}
	if ev := e.audit.last(); ev.Action != audit.ActionSignOut || ev.ActorID != e.alice {
		t.Errorf("event = %+v", ev)
	}
}

func TestCreateUser(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	_, err := createUser(t.Context(), e.svc, NewUser{Email: "ALICE@example.test", DisplayName: "Dup", Role: identity.RoleAdmin, Password: alicePassword})
	if !errors.Is(err, ErrEmailTaken) {
		t.Errorf("duplicate e-mail: %v, want ErrEmailTaken", err)
	}
	var pe *PolicyError
	_, err = createUser(t.Context(), e.svc, NewUser{Email: "new@example.test", DisplayName: "New", Role: identity.RoleAdmin, Password: "short"})
	if !errors.As(err, &pe) {
		t.Errorf("weak password: %v, want PolicyError", err)
	}
	for _, bad := range []NewUser{
		{Email: "x", DisplayName: "X", Role: identity.RoleAdmin, Password: alicePassword},
		{Email: "y@example.test", DisplayName: " ", Role: identity.RoleAdmin, Password: alicePassword},
		{Email: "z@example.test", DisplayName: "Z", Role: "root", Password: alicePassword},
	} {
		if _, err := createUser(t.Context(), e.svc, bad); err == nil {
			t.Errorf("createUser(%+v) succeeded", bad)
		}
	}
}
