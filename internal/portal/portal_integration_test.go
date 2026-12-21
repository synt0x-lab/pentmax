//go:build integration

package portal_test

import (
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/mail/mailtest"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/portal"
	"github.com/synt0x-lab/pentmax/internal/session"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

const (
	clientPassword = "violet otter balances 42 teacups"
	ttl            = 72 * time.Hour
)

type env struct {
	svc      *portal.Service
	clients  *clients.Service
	auth     *auth.Service
	sessions *session.Manager
	db       *sql.DB
	q        *store.Queries
	all      policy.InternalScope
	ada      audit.Actor
	// offset shifts the portal service's clock (expiry tests).
	offset atomic.Int64
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, nil, nil)
	sessions := session.NewManager(pool, session.Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 12 * time.Hour}, time.Now)
	authn := auth.NewService(auth.Options{
		DB: pool, Hasher: auth.NewHasher(), Sessions: sessions,
		Throttle: auth.ThrottleConfig{MaxFailures: 5, Lockout: time.Minute, LockoutMax: 10 * time.Minute},
		Audit:    rec, Log: slog.New(slog.DiscardHandler),
	})
	e := &env{
		clients: clients.New(clients.Options{DB: pool, Audit: rec}), auth: authn, sessions: sessions,
		db: pool, q: store.New(pool),
	}
	e.svc = portal.New(portal.Options{
		DB: pool, Audit: rec, Auth: authn, Sessions: sessions, TTL: ttl,
		Now: func() time.Time { return time.Now().Add(time.Duration(e.offset.Load())) },
	})
	// The inviting admin must exist: invitations reference their creator.
	ada, err := useradmin.New(useradmin.Options{DB: pool, Auth: authn, Audit: rec}).Create(t.Context(),
		useradmin.Actor{Source: audit.SourceCLI}, useradmin.NewUser{
			Email: "ada@example.test", DisplayName: "Ada", Role: identity.RoleAdmin, Password: clientPassword,
		})
	if err != nil {
		t.Fatal(err)
	}
	e.all, _ = policy.InternalScopeFor(identity.Principal{UserID: ada.ID, Role: identity.RoleAdmin, State: identity.StateFull})
	e.ada = audit.Actor{UserID: ada.ID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	return e
}

// contact creates a client with one contact and returns both IDs.
func (e *env) contact(t *testing.T, client, email string) (cid, kid id.ID) {
	t.Helper()
	c, err := e.clients.Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: client})
	if err != nil {
		t.Fatal(err)
	}
	k, err := e.clients.CreateContact(t.Context(), e.all, e.ada, c.ID, clients.ContactInput{Name: "Carol Client", Email: email})
	if err != nil {
		t.Fatal(err)
	}
	return c.ID, k.ID
}

func (e *env) getContact(t *testing.T, cid, kid id.ID) clients.Contact {
	t.Helper()
	c, err := e.clients.Get(t.Context(), e.all, cid)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range c.Contacts {
		if k.ID == kid {
			return k
		}
	}
	t.Fatalf("contact %s not found", kid)
	return clients.Contact{}
}

func (e *env) invite(t *testing.T, cid, kid id.ID) portal.Invitation {
	t.Helper()
	inv, err := e.svc.Invite(t.Context(), e.all, e.ada, cid, kid, false)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func (e *env) accept(t *testing.T, token string) auth.SignInResult {
	t.Helper()
	res, err := e.svc.Accept(t.Context(), token, clientPassword, "Carol", session.Meta{ClientIP: "203.0.113.9"})
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	return res
}

func (e *env) countUsers(t *testing.T, email string) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM users WHERE email = ?", email).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestInviteAndAccept(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	cid, kid := e.contact(t, "ACME", "Carol@Example.test")
	inv := e.invite(t, cid, kid)
	if len(inv.Token) != 43 || !inv.ExpiresAt.After(time.Now().Add(ttl-time.Minute)) {
		t.Errorf("invitation = %+v", inv)
	}
	if k := e.getContact(t, cid, kid); k.InvitationExpiresAt == nil || k.PortalAccess {
		t.Errorf("contact after invite = %+v", k)
	}
	info, err := e.svc.Inspect(ctx, inv.Token)
	if err != nil || info.Email != "carol@example.test" || info.Name != "Carol Client" {
		t.Fatalf("inspect = %+v, %v", info, err)
	}

	// A rejected password does not use up the invitation.
	var pe *auth.PolicyError
	if _, err := e.svc.Accept(ctx, inv.Token, "short", "Carol", session.Meta{}); !errors.As(err, &pe) {
		t.Fatalf("weak password: %v", err)
	}
	res := e.accept(t, inv.Token)
	p := res.Principal
	if p.Role != identity.RoleClient || p.State != identity.StatePartial || p.PendingStep != identity.StepMFAEnrolment ||
		p.Email != "carol@example.test" || p.DisplayName != "Carol" {
		t.Errorf("principal = %+v", p)
	}
	got, err := e.sessions.Authenticate(ctx, res.Token)
	if err != nil || got.UserID != p.UserID || got.State != identity.StatePartial {
		t.Errorf("session = %+v, %v", got, err)
	}
	if k := e.getContact(t, cid, kid); !k.PortalAccess || k.InvitationExpiresAt != nil {
		t.Errorf("contact after accept = %+v", k)
	}
	if n := e.countUsers(t, "carol@example.test"); n != 1 {
		t.Errorf("%d accounts", n)
	}

	// The token works once.
	if _, err := e.svc.Accept(ctx, inv.Token, clientPassword, "Mallory", session.Meta{}); !errors.Is(err, portal.ErrInvalidInvitation) {
		t.Errorf("replay: %v", err)
	}
	if _, err := e.svc.Inspect(ctx, inv.Token); !errors.Is(err, portal.ErrInvalidInvitation) {
		t.Errorf("inspect after use: %v", err)
	}
	if _, err := e.svc.Invite(ctx, e.all, e.ada, cid, kid, false); !errors.Is(err, portal.ErrPortalAccess) {
		t.Errorf("invite with access: %v", err)
	}
	// The scope comes from the contact link, once the session is full.
	full := p
	full.State, full.PendingStep = identity.StateFull, ""
	if sc, err := e.svc.Scope(ctx, full); err != nil || sc.ClientID() != cid {
		t.Errorf("scope = %+v, %v", sc, err)
	}
	if _, err := e.svc.Scope(ctx, p); !errors.Is(err, portal.ErrNoClient) {
		t.Errorf("scope of a partial session: %v", err)
	}

	var actions []string
	for _, r := range audittest.Records(t, e.db) {
		actions = append(actions, r.Action+"/"+r.Outcome)
		if strings.Contains(r.Details, inv.Token) || strings.Contains(strings.ToLower(r.Details), "carol") {
			t.Errorf("audit details hold the token or personal data: %s", r.Details)
		}
		if r.Action == audit.ActionSignIn && r.Outcome == audit.OutcomeSuccess && !strings.Contains(r.Details, `"via":"invitation"`) {
			t.Errorf("sign-in details = %s", r.Details)
		}
	}
	want := "user.create/success,client.create/success,client.contact_create/success,portal.invite/success," +
		"portal.invitation_accept/success,auth.sign_in/success,portal.invitation_accept/failure,portal.invite/denied"
	if got := strings.Join(actions, ","); got != want {
		t.Errorf("audit =\n%s\nwant\n%s", got, want)
	}
}

func TestAcceptRace(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	cid, kid := e.contact(t, "ACME", "carol@example.test")
	inv := e.invite(t, cid, kid)
	const n = 4
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			_, err := e.svc.Accept(t.Context(), inv.Token, clientPassword, "Carol", session.Meta{})
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, portal.ErrInvalidInvitation), errors.Is(err, portal.ErrEmailTaken):
			default:
				t.Errorf("accept: %v", err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || e.countUsers(t, "carol@example.test") != 1 {
		t.Errorf("%d acceptances, %d accounts; want exactly one", ok.Load(), e.countUsers(t, "carol@example.test"))
	}
}

func TestInviteRefusals(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	cid, kid := e.contact(t, "ACME", "carol@example.test")
	other, _ := e.contact(t, "Beta", "dave@example.test")
	noMail, err := e.clients.CreateContact(ctx, e.all, e.ada, cid, clients.ContactInput{Name: "No Mail"})
	if err != nil {
		t.Fatal(err)
	}
	taken, err := e.clients.CreateContact(ctx, e.all, e.ada, cid, clients.ContactInput{Name: "Ada", Email: "ada@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	missing, _ := id.New()
	for _, c := range []struct {
		name     string
		cid, kid id.ID
		want     error
	}{
		{"no e-mail", cid, noMail.ID, portal.ErrNoEmail},
		{"address of an account", cid, taken.ID, portal.ErrEmailTaken},
		{"another client's contact", other, kid, portal.ErrNotFound},
		{"missing contact", cid, missing, portal.ErrNotFound},
		{"missing client", missing, kid, portal.ErrNotFound},
	} {
		if _, err := e.svc.Invite(ctx, e.all, e.ada, c.cid, c.kid, false); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if err := e.svc.RevokeInvitation(ctx, e.all, e.ada, cid, kid); !errors.Is(err, portal.ErrNoInvitation) {
		t.Errorf("revoke without invitation: %v", err)
	}
	if err := e.svc.RevokeAccess(ctx, e.all, e.ada, cid, kid); !errors.Is(err, portal.ErrNoPortalAccess) {
		t.Errorf("revoke access without access: %v", err)
	}

	// A new invitation replaces the pending one; a cancelled one is dead.
	first := e.invite(t, cid, kid)
	second := e.invite(t, cid, kid)
	if _, err := e.svc.Inspect(ctx, first.Token); !errors.Is(err, portal.ErrInvalidInvitation) {
		t.Errorf("replaced invitation: %v", err)
	}
	if err := e.svc.RevokeInvitation(ctx, e.all, e.ada, cid, kid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Inspect(ctx, second.Token); !errors.Is(err, portal.ErrInvalidInvitation) {
		t.Errorf("cancelled invitation: %v", err)
	}
	for _, bad := range []string{"", "x", strings.Repeat("A", 43), first.Token + "A"} {
		if _, err := e.svc.Inspect(ctx, bad); !errors.Is(err, portal.ErrInvalidInvitation) {
			t.Errorf("token %q: %v", bad, err)
		}
	}
}

func TestInvitationExpiresAndFollowsTheAddress(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	cid, kid := e.contact(t, "ACME", "carol@example.test")
	inv := e.invite(t, cid, kid)

	e.offset.Store(int64(ttl + time.Second))
	if _, err := e.svc.Inspect(ctx, inv.Token); !errors.Is(err, portal.ErrInvalidInvitation) {
		t.Errorf("expired: %v", err)
	}
	if _, err := e.svc.Accept(ctx, inv.Token, clientPassword, "Carol", session.Meta{}); !errors.Is(err, portal.ErrInvalidInvitation) {
		t.Errorf("accept expired: %v", err)
	}
	if n, err := e.svc.DeleteExpired(ctx); err != nil || n != 1 {
		t.Errorf("cleanup = %d, %v", n, err)
	}
	e.offset.Store(0)

	// Changing the address cancels the invitation: it was meant for the old one.
	inv = e.invite(t, cid, kid)
	k := e.getContact(t, cid, kid)
	if _, err := e.clients.UpdateContact(ctx, e.all, e.ada, cid, kid, k.Version, clients.ContactInput{
		Name: k.Name, Email: "mallory@example.test",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Inspect(ctx, inv.Token); !errors.Is(err, portal.ErrInvalidInvitation) {
		t.Errorf("after address change: %v", err)
	}
	if k := e.getContact(t, cid, kid); k.InvitationExpiresAt != nil {
		t.Errorf("contact still shows an invitation: %+v", k)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionContactUpdate, audit.OutcomeSuccess); !ok || ev.Details["invitation_cancelled"] != "true" {
		t.Errorf("update event = %+v", ev)
	}
	if e.countUsers(t, "mallory@example.test")+e.countUsers(t, "carol@example.test") != 0 {
		t.Error("an account was created")
	}
}

func TestRevokeAccess(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	cid, kid := e.contact(t, "ACME", "carol@example.test")
	res := e.accept(t, e.invite(t, cid, kid).Token)
	uid := res.Principal.UserID

	if err := e.svc.RevokeAccess(ctx, e.all, e.ada, cid, kid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.sessions.Authenticate(ctx, res.Token); !errors.Is(err, session.ErrNoSession) {
		t.Errorf("session after revocation: %v", err)
	}
	if k := e.getContact(t, cid, kid); k.PortalAccess {
		t.Errorf("contact still linked: %+v", k)
	}
	u, err := e.q.GetUser(ctx, uid)
	if err != nil || !u.RemovedAt.Valid || !u.DeactivatedAt.Valid || u.HasPassword || u.HasMfa != 0 ||
		u.Email != useradmin.RemovedEmail(uid) || u.DisplayName != useradmin.RemovedDisplayName {
		t.Errorf("account after revocation = %+v, %v", u, err)
	}
	if _, err := e.auth.SignIn(ctx, identity.SurfacePortal, "carol@example.test", clientPassword, session.Meta{}); err == nil {
		t.Error("the revoked account can sign in")
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionPortalAccessRevoke, audit.OutcomeSuccess)
	if !ok || ev.TargetID != kid || ev.Details["user_id"] != uid.String() || ev.Details["sessions_revoked"] != "1" {
		t.Errorf("revoke event = %+v", ev)
	}

	// The contact can be invited again (a new account) and, like its client,
	// deleted.
	again := e.accept(t, e.invite(t, cid, kid).Token)
	if again.Principal.UserID == uid {
		t.Error("the removed account was reused")
	}
	if err := e.svc.RevokeAccess(ctx, e.all, e.ada, cid, kid); err != nil {
		t.Fatal(err)
	}
	k := e.getContact(t, cid, kid)
	if err := e.clients.DeleteContact(ctx, e.all, e.ada, cid, kid, k.Version); err != nil {
		t.Fatalf("delete contact: %v", err)
	}
	c, err := e.clients.Get(ctx, e.all, cid)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.clients.Delete(ctx, e.all, e.ada, cid, c.Version); err != nil {
		t.Fatalf("delete client: %v", err)
	}
	if res := audittest.Verify(t, e.db); res.Events == 0 {
		t.Error("empty audit chain")
	}
}

func TestPortalEngagementsAreScoped(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	acme, kid := e.contact(t, "ACME", "carol@example.test")
	beta, _ := e.contact(t, "Beta", "dave@example.test")
	res := e.accept(t, e.invite(t, acme, kid).Token)
	p := res.Principal
	p.State, p.PendingStep = identity.StateFull, ""
	sc, err := e.svc.Scope(ctx, p)
	if err != nil {
		t.Fatal(err)
	}

	mk := func(client id.ID, name string, state lifecycle.State) id.ID {
		t.Helper()
		eid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := e.q.CreateEngagement(ctx, store.CreateEngagementParams{
			ID: eid, ClientID: id.NullID{ID: client, Valid: true}, Name: name, ReportLocale: "en", OwnerID: e.ada.UserID,
		}); err != nil {
			t.Fatal(err)
		}
		if state != lifecycle.Draft {
			if _, err := e.db.ExecContext(ctx, "UPDATE engagements SET state = ?, state_changed_at = NOW(6) WHERE id = ?", string(state), eid); err != nil {
				t.Fatal(err)
			}
		}
		return eid
	}
	own := mk(acme, "Own testing", lifecycle.Testing)
	mk(acme, "Own draft", lifecycle.Draft)
	foreign := mk(beta, "Foreign testing", lifecycle.Testing)

	list, err := e.svc.Engagements(ctx, sc)
	if err != nil || len(list) != 1 || list[0].ID != own || list[0].State != lifecycle.Testing || list[0].StateChangedAt == nil {
		t.Errorf("engagements = %+v, %v", list, err)
	}
	if got, err := e.svc.Engagement(ctx, sc, own); err != nil || got.Name != "Own testing" {
		t.Errorf("own = %+v, %v", got, err)
	}
	if _, err := e.svc.Engagement(ctx, sc, foreign); !errors.Is(err, portal.ErrNotFound) {
		t.Errorf("foreign: %v", err)
	}
	// An internal principal has no portal scope.
	if _, err := e.svc.Scope(ctx, identity.Principal{UserID: e.ada.UserID, Role: identity.RoleAdmin, State: identity.StateFull}); !errors.Is(err, portal.ErrNoClient) {
		t.Errorf("admin scope: %v", err)
	}
}

// With mail, the invitation link goes to the contact's address and is not
// returned to the admin; without mail, asking for it fails.
func TestInvitationByEmail(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	cid, kid := e.contact(t, "ACME Ltd", "carol@acme.test")
	if _, err := e.svc.Invite(ctx, e.all, e.ada, cid, kid, true); !errors.Is(err, portal.ErrMailUnavailable) {
		t.Fatalf("without mail: %v", err)
	}
	outbox := &mailtest.Outbox{}
	mailer := mailtest.New(t, e.db, outbox)
	rec := audittest.New(t, e.db, nil, nil)
	svc := portal.New(portal.Options{DB: e.db, Audit: rec, Auth: e.auth, Sessions: e.sessions, Mail: mailer, TTL: ttl})
	if !svc.MailEnabled() {
		t.Fatal("mail not enabled")
	}
	inv, err := svc.Invite(ctx, e.all, e.ada, cid, kid, true)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Token != "" || !inv.Emailed {
		t.Fatalf("invitation = %+v", inv)
	}
	mailtest.Drain(t, e.db, map[string]jobs.Handler{mail.JobKind: mailer.Send})
	msgs := outbox.Messages()
	if len(msgs) != 1 || msgs[0].To != "carol@acme.test" ||
		!strings.HasPrefix(msgs[0].Link(), mailtest.PortalOrigin+"/portal/invite#") {
		t.Fatalf("messages = %+v", msgs)
	}
	for _, leak := range []string{"ACME", "Carol"} {
		if strings.Contains(msgs[0].Raw, leak) {
			t.Fatalf("message contains %q", leak)
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionPortalInvite, audit.OutcomeSuccess); !ok || ev.Details["delivery"] != "email" {
		t.Fatalf("invite event = %+v", ev)
	}
	if _, err := svc.Accept(ctx, msgs[0].Token(), clientPassword, "Carol", session.Meta{ClientIP: "203.0.113.9"}); err != nil {
		t.Fatalf("accept the mailed link: %v", err)
	}
}
