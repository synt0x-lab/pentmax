//go:build integration

package pwreset_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/mail/mailtest"
	"github.com/synt0x-lab/pentmax/internal/pwreset"
	"github.com/synt0x-lab/pentmax/internal/session"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

const (
	oldPassword = "violet otter balances 42 teacups"
	newPassword = "copper heron folds 17 maps" //nolint:gosec // G101: a test password.
	ttl         = 30 * time.Minute
)

var meta = session.Meta{ClientIP: "203.0.113.9"}

type env struct {
	svc    *pwreset.Service
	auth   *auth.Service
	users  *useradmin.Service
	db     *sql.DB
	q      *store.Queries
	outbox *mailtest.Outbox
	mail   *mail.Service
	// offset shifts the reset service's clock.
	offset atomic.Int64
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, nil, nil)
	sessions := session.NewManager(pool, session.Config{IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour}, nil)
	authn := auth.NewService(auth.Options{
		DB: pool, Hasher: auth.NewHasher(), Sessions: sessions,
		Throttle: auth.ThrottleConfig{MaxFailures: 5, Lockout: time.Minute, LockoutMax: 10 * time.Minute},
		Audit:    rec, Log: slog.New(slog.DiscardHandler),
	})
	e := &env{auth: authn, db: pool, q: store.New(pool), outbox: &mailtest.Outbox{}}
	e.mail = mailtest.New(t, pool, e.outbox)
	e.users = useradmin.New(useradmin.Options{DB: pool, Auth: authn, Audit: rec})
	e.svc = pwreset.New(pwreset.Options{
		DB: pool, Audit: rec, Auth: authn, Mail: e.mail, TTL: ttl,
		Now: func() time.Time { return time.Now().Add(time.Duration(e.offset.Load())) },
	})
	return e
}

func (e *env) drain(t *testing.T) {
	t.Helper()
	mailtest.Drain(t, e.db, map[string]jobs.Handler{mail.JobKind: e.mail.Send, pwreset.JobKind: e.svc.HandleRequest})
}

// user creates an account with oldPassword; a client account is linked to a
// contact.
func (e *env) user(t *testing.T, email string, role identity.Role) id.ID {
	t.Helper()
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := e.auth.HashNewPassword(t.Context(), oldPassword, email)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.q.CreateUser(t.Context(), store.CreateUserParams{
		ID: uid, Email: email, DisplayName: "U", Role: string(role),
		PasswordHash: sql.NullString{String: hash, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	if role == identity.RoleClient {
		if _, err := dbtest.LinkPortalUser(t.Context(), e.db, uid); err != nil {
			t.Fatal(err)
		}
	}
	return uid
}

func (e *env) addSessionAndToken(t *testing.T, uid id.ID) {
	t.Helper()
	m := session.NewManager(e.db, session.Config{IdleTimeout: time.Hour, AbsoluteTimeout: time.Hour}, nil)
	if _, err := m.Create(context.WithoutCancel(t.Context()), e.q, uid, session.Full(time.Now()), meta); err != nil {
		t.Fatal(err)
	}
	tid, _ := id.New()
	hash := sha256.Sum256([]byte(tid.String()))
	now := time.Now().UTC()
	if err := e.q.CreateAPIToken(t.Context(), store.CreateAPITokenParams{
		ID: tid, UserID: uid, TokenHash: hash[:], Name: "t", Scope: string(identity.TokenRead),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

func (e *env) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// request asks for a reset and runs the jobs; it returns the messages sent.
func (e *env) request(t *testing.T, surface identity.Surface, email string) []mailtest.Message {
	t.Helper()
	before := len(e.outbox.Messages())
	if err := e.svc.Request(t.Context(), surface, email, meta); err != nil {
		t.Fatalf("request %s: %v", email, err)
	}
	e.drain(t)
	return e.outbox.Messages()[before:]
}

func (e *env) signIn(t *testing.T, surface identity.Surface, email, password string) error {
	t.Helper()
	_, err := e.auth.SignIn(t.Context(), surface, email, password, meta)
	return err
}

func TestResetFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	ada := e.user(t, "ada@example.test", identity.RolePentester)
	e.addSessionAndToken(t, ada)
	e.addSessionAndToken(t, ada)

	msgs := e.request(t, identity.SurfaceInternal, "  ADA@example.test ")
	if len(msgs) != 1 || msgs[0].To != "ada@example.test" || msgs[0].Subject != "Reset your Pentmax password" {
		t.Fatalf("messages = %+v", msgs)
	}
	link := msgs[0].Link()
	if !strings.HasPrefix(link, mailtest.InternalOrigin+"/reset-password#") {
		t.Fatalf("link = %q", link)
	}
	token := msgs[0].Token()
	// The token never rests in the database, only its hash.
	if n := e.count(t, "SELECT COUNT(*) FROM jobs WHERE payload LIKE ?", "%"+token+"%"); n != 0 {
		t.Fatal("token in a job payload")
	}
	if n := e.count(t, "SELECT COUNT(*) FROM jobs WHERE payload LIKE '%ada@%'"); n != 0 {
		t.Fatal("address in a job payload")
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionPasswordResetRequest, audit.OutcomeSuccess); !ok ||
		ev.TargetID != ada || ev.Source != audit.SourceJob || ev.ClientIP != meta.ClientIP {
		t.Fatalf("request event = %+v", ev)
	}

	// A weak password is refused and leaves the link usable.
	var pe *auth.PolicyError
	if err := e.svc.Reset(ctx, identity.SurfaceInternal, token, "short", meta); !errors.As(err, &pe) {
		t.Fatalf("weak password: %v", err)
	}
	if err := e.svc.Reset(ctx, identity.SurfaceInternal, token, newPassword, meta); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if s, k := e.count(t, "SELECT COUNT(*) FROM sessions WHERE user_id = ?", ada),
		e.count(t, "SELECT COUNT(*) FROM api_tokens WHERE user_id = ?", ada); s != 0 || k != 0 {
		t.Fatalf("after reset: %d sessions, %d tokens", s, k)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionPasswordReset, audit.OutcomeSuccess)
	if !ok || ev.TargetID != ada || ev.Details["sessions_revoked"] != "2" || ev.Details["tokens_revoked"] != "2" {
		t.Fatalf("reset event = %+v", ev)
	}
	if err := e.signIn(t, identity.SurfaceInternal, "ada@example.test", newPassword); err != nil {
		t.Fatalf("sign-in with the new password: %v", err)
	}
	if err := e.signIn(t, identity.SurfaceInternal, "ada@example.test", oldPassword); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("sign-in with the old password: %v", err)
	}
	// Single use.
	if err := e.svc.Reset(ctx, identity.SurfaceInternal, token, "another fine phrase 99", meta); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("second use: %v", err)
	}
	if _, ok := audittest.Find(t, e.db, audit.ActionPasswordReset, audit.OutcomeFailure); !ok {
		t.Fatal("refused reset not audited")
	}
}

// Every request is answered the same way, before the address is looked up;
// only the audit log, written by the worker, tells them apart.
func TestRequestRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	ada := e.user(t, "ada@example.test", identity.RolePentester)
	gone := e.user(t, "gone@example.test", identity.RolePentester)
	carol := e.user(t, "carol@example.test", identity.RoleClient)
	if _, err := e.db.ExecContext(ctx, "UPDATE users SET deactivated_at = NOW(6) WHERE id = ?", gone); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		surface identity.Surface
		email   string
		reason  string
		target  id.ID
	}{
		{identity.SurfaceInternal, "nobody@example.test", "unknown_account", id.ID{}},
		{identity.SurfaceInternal, "gone@example.test", "deactivated", gone},
		{identity.SurfaceInternal, "carol@example.test", "wrong_surface", carol},
		{identity.SurfacePortal, "ada@example.test", "wrong_surface", ada},
	} {
		if msgs := e.request(t, tc.surface, tc.email); len(msgs) != 0 {
			t.Errorf("%s on %s: sent %+v", tc.email, tc.surface, msgs)
		}
		events := audittest.Records(t, e.db)
		found := slices.ContainsFunc(events, func(r audit.Record) bool {
			return r.Action == audit.ActionPasswordResetRequest && r.Outcome == audit.OutcomeDenied &&
				r.TargetID == tc.target && strings.Contains(r.Details, `"reason":"`+tc.reason+`"`)
		})
		if !found {
			t.Errorf("%s on %s: no denied event with reason %s", tc.email, tc.surface, tc.reason)
		}
	}
	// The unknown address is recorded as a digest only.
	for _, r := range audittest.Records(t, e.db) {
		if strings.Contains(r.Details, "nobody") {
			t.Fatalf("address in the audit log: %s", r.Details)
		}
	}

	// A portal account gets a portal link; a second request within minutes
	// sends nothing (no mailbox flooding).
	msgs := e.request(t, identity.SurfacePortal, "carol@example.test")
	if len(msgs) != 1 || !strings.HasPrefix(msgs[0].Link(), mailtest.PortalOrigin+"/portal/reset-password#") {
		t.Fatalf("portal link: %+v", msgs)
	}
	if again := e.request(t, identity.SurfacePortal, "carol@example.test"); len(again) != 0 {
		t.Fatalf("resent within minutes: %+v", again)
	}
	if err := e.svc.Request(ctx, identity.SurfaceInternal, "not an address", meta); !errors.Is(err, pwreset.ErrInvalidEmail) {
		t.Fatalf("malformed: %v", err)
	}
}

func TestResetLinkLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	ada := e.user(t, "ada@example.test", identity.RolePentester)

	token := e.request(t, identity.SurfaceInternal, "ada@example.test")[0].Token()
	// Only on the surface it was made for.
	if err := e.svc.Reset(ctx, identity.SurfacePortal, token, newPassword, meta); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("other surface: %v", err)
	}
	// Expired.
	e.offset.Store(int64(ttl + time.Second))
	if err := e.svc.Reset(ctx, identity.SurfaceInternal, token, newPassword, meta); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("expired: %v", err)
	}
	// A newer link replaces the older one.
	e.offset.Store(int64(6 * time.Minute))
	first := e.request(t, identity.SurfaceInternal, "ada@example.test")[0].Token()
	e.offset.Store(int64(12 * time.Minute))
	second := e.request(t, identity.SurfaceInternal, "ada@example.test")[0].Token()
	if err := e.svc.Reset(ctx, identity.SurfaceInternal, first, newPassword, meta); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("replaced link: %v", err)
	}
	// Deactivation drops the pending link.
	if _, err := e.users.Deactivate(ctx, useradmin.Actor{Source: audit.SourceCLI}, ada); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM password_resets WHERE user_id = ?", ada); n != 0 {
		t.Fatal("reset survived deactivation")
	}
	if err := e.svc.Reset(ctx, identity.SurfaceInternal, second, newPassword, meta); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("deactivated account: %v", err)
	}
	for _, bad := range []string{"", "x", strings.Repeat("A", 43), first + "x"} {
		if err := e.svc.Reset(ctx, identity.SurfaceInternal, bad, newPassword, meta); !errors.Is(err, pwreset.ErrInvalidToken) {
			t.Errorf("token %q: %v", bad, err)
		}
	}
}

// A reset proves control of the mailbox: it ends a lockout, but never the
// second factor.
func TestResetClearsLockout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ada := e.user(t, "ada@example.test", identity.RolePentester)
	if _, err := e.db.ExecContext(t.Context(),
		"UPDATE users SET failed_logins = 9, locked_until = NOW(6) + INTERVAL 1 HOUR WHERE id = ?", ada); err != nil {
		t.Fatal(err)
	}
	token := e.request(t, identity.SurfaceInternal, "ada@example.test")[0].Token()
	if err := e.svc.Reset(t.Context(), identity.SurfaceInternal, token, newPassword, meta); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM users WHERE id = ? AND failed_logins = 0 AND locked_until IS NULL", ada); n != 1 {
		t.Fatal("lockout not cleared")
	}
}

// The request does the same work for every address: seal and queue. Its
// duration must not depend on whether the address has an account. The
// structure guarantees it; this measures it on the real database.
func TestRequestTimingDoesNotRevealAccounts(t *testing.T) {
	e := newEnv(t)
	e.user(t, "ada@example.test", identity.RolePentester)
	const rounds = 40
	var known, unknown []time.Duration
	for i := range rounds * 2 {
		email := "ada@example.test"
		if i%2 == 1 {
			email = "nobody@example.test"
		}
		start := time.Now()
		if err := e.svc.Request(t.Context(), identity.SurfaceInternal, email, meta); err != nil {
			t.Fatal(err)
		}
		d := time.Since(start)
		if i%2 == 0 {
			known = append(known, d)
		} else {
			unknown = append(unknown, d)
		}
	}
	median := func(ds []time.Duration) time.Duration {
		slices.Sort(ds)
		return ds[len(ds)/2]
	}
	mk, mu := median(known), median(unknown)
	t.Logf("median request: known %v, unknown %v", mk, mu)
	if ratio := float64(mk) / float64(mu); ratio < 0.5 || ratio > 2 {
		t.Fatalf("known %v vs unknown %v: the timing tells accounts apart", mk, mu)
	}
	// Both kinds queued the same job.
	if n := e.count(t, "SELECT COUNT(*) FROM jobs WHERE kind = ?", pwreset.JobKind); n != rounds*2 {
		t.Fatalf("%d jobs queued", n)
	}
}

func TestUnavailableWithoutMail(t *testing.T) {
	t.Parallel()
	svc := pwreset.New(pwreset.Options{DB: mysqlServer.AppDB(t), TTL: ttl})
	if svc.Available() {
		t.Fatal("available")
	}
	if err := svc.Request(t.Context(), identity.SurfaceInternal, "ada@example.test", meta); !errors.Is(err, pwreset.ErrUnavailable) {
		t.Fatalf("request: %v", err)
	}
}
