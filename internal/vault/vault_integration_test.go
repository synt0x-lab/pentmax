//go:build integration

package vault_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/mail/mailtest"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/vault"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

type env struct {
	svc   *vault.Service
	db    *sql.DB
	q     *store.Queries
	audit *audit.Log
	logs  *bytes.Buffer
	keys  *vault.Keyring
	// all is the admin's scope, pete's a pentester assigned to nothing.
	all, pete policy.InternalScope
	ada       audit.Actor
	// carol is a portal user of client acme; dave of another client.
	carol, dave     policy.PortalScope
	carolA          audit.Actor
	acme, otherClnt id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	logs := &bytes.Buffer{}
	rec := audittest.New(t, pool, slog.New(slog.NewJSONHandler(logs, nil)), nil)
	keys, err := vault.NewKeyring(key(1))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{
		svc: vault.New(vault.Options{DB: pool, Audit: rec, Keys: keys}), db: pool, q: store.New(pool), audit: rec,
		logs: logs, keys: keys,
	}
	user := func(email string, role identity.Role) id.ID {
		uid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := e.q.CreateUser(t.Context(), store.CreateUserParams{ID: uid, Email: email, DisplayName: "U", Role: string(role)}); err != nil {
			t.Fatal(err)
		}
		return uid
	}
	ada := user("ada@example.test", identity.RoleAdmin)
	pete := user("pete@example.test", identity.RolePentester)
	e.all, _ = policy.InternalScopeFor(identity.Principal{UserID: ada, Role: identity.RoleAdmin, State: identity.StateFull})
	e.pete, _ = policy.InternalScopeFor(identity.Principal{UserID: pete, Role: identity.RolePentester, State: identity.StateFull})
	e.ada = audit.Actor{UserID: ada, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	portalUser := func(email string) (policy.PortalScope, id.ID, id.ID) {
		uid := user(email, identity.RoleClient)
		cid, err := dbtest.LinkPortalUser(t.Context(), pool, uid)
		if err != nil {
			t.Fatal(err)
		}
		sc, ok := policy.PortalScopeFor(identity.Principal{UserID: uid, Role: identity.RoleClient, State: identity.StateFull}, cid)
		if !ok {
			t.Fatal("no portal scope")
		}
		return sc, cid, uid
	}
	var carolID id.ID
	e.carol, e.acme, carolID = portalUser("carol@example.test")
	e.dave, e.otherClnt, _ = portalUser("dave@example.test")
	e.carolA = audit.Actor{UserID: carolID, Source: audit.SourceHTTP, ClientIP: "203.0.113.9"}
	return e
}

func (e *env) engagement(t *testing.T, cid id.ID, st lifecycle.State) id.ID {
	t.Helper()
	eid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.q.CreateEngagement(t.Context(), store.CreateEngagementParams{
		ID: eid, ClientID: id.NullID{ID: cid, Valid: true}, Name: "Web " + eid.String(), ReportLocale: "en", OwnerID: e.ada.UserID,
	}); err != nil {
		t.Fatal(err)
	}
	e.setState(t, eid, st)
	return eid
}

func (e *env) setState(t *testing.T, eid id.ID, st lifecycle.State) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), "UPDATE engagements SET state = ?, state_changed_at = NOW(6) WHERE id = ?", string(st), eid); err != nil {
		t.Fatal(err)
	}
}

func input(label, secret string) vault.Input {
	in := vault.Input{Label: label, Kind: "password", Username: "admin", Target: "https://app.example.test/"}
	if secret != "" {
		s := config.NewSecret(secret)
		in.Secret = &s
	}
	return in
}

func (e *env) reveal(t *testing.T, sc policy.InternalScope, eid, vid id.ID) (string, error) {
	t.Helper()
	s, err := e.svc.Reveal(t.Context(), sc, e.ada, eid, vid)
	return s.Reveal(), err
}

func TestInternalEntries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	eid := e.engagement(t, e.acme, lifecycle.Testing)

	created, err := e.svc.Create(ctx, e.all, e.ada, eid, input("App admin", "first-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if created.Label != "App admin" || created.CreatedVia != vault.ViaInternal || created.Version != 1 ||
		created.SecretSetAt == nil || created.CreatedBy.ID != e.ada.UserID || created.LastRevealedBy != nil {
		t.Fatalf("created = %+v", created)
	}
	if got, err := e.reveal(t, e.all, eid, created.ID); err != nil || got != "first-secret" {
		t.Fatalf("reveal = %q, %v", got, err)
	}
	after, err := e.svc.Get(ctx, e.all, eid, created.ID)
	if err != nil || after.LastRevealedBy == nil || after.LastRevealedBy.ID != e.ada.UserID || after.Version != 1 {
		t.Errorf("after reveal = %+v %v", after, err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionVaultReveal, audit.OutcomeSuccess); !ok ||
		ev.TargetID != eid || ev.Details["entry_id"] != created.ID.String() {
		t.Errorf("reveal event = %+v", ev)
	}

	// A change without a secret keeps it; with one, replaces it.
	if _, err := e.svc.Update(ctx, e.all, e.ada, eid, created.ID, 7, input("x", "")); !errors.Is(err, vault.ErrVersionMismatch) {
		t.Errorf("stale update: %v", err)
	}
	up, err := e.svc.Update(ctx, e.all, e.ada, eid, created.ID, 1, input("App admin 2", ""))
	if err != nil || up.Label != "App admin 2" || up.Version != 2 {
		t.Fatalf("update = %+v %v", up, err)
	}
	if got, _ := e.reveal(t, e.all, eid, created.ID); got != "first-secret" {
		t.Errorf("kept secret = %q", got)
	}
	if _, err := e.svc.Update(ctx, e.all, e.ada, eid, created.ID, 2, input("App admin 2", "second-secret")); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.reveal(t, e.all, eid, created.ID); got != "second-secret" {
		t.Errorf("replaced secret = %q", got)
	}

	// An unassigned pentester sees nothing; a foreign engagement is missing.
	if _, err := e.svc.List(ctx, e.pete, eid); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("pete list: %v", err)
	}
	if _, err := e.reveal(t, e.pete, eid, created.ID); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("pete reveal: %v", err)
	}
	if _, err := e.svc.Create(ctx, e.pete, e.ada, eid, input("x", "y")); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("pete create: %v", err)
	}
	other := e.engagement(t, e.acme, lifecycle.Testing)
	if _, err := e.reveal(t, e.all, other, created.ID); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("entry through another engagement: %v", err)
	}

	// Closed for changes outside scoping, ready, testing and retest.
	e.setState(t, eid, lifecycle.Reporting)
	if _, err := e.svc.Create(ctx, e.all, e.ada, eid, input("x", "y")); !errors.Is(err, vault.ErrEngagementState) {
		t.Errorf("create in reporting: %v", err)
	}
	if got, err := e.reveal(t, e.all, eid, created.ID); err != nil || got != "second-secret" {
		t.Errorf("reveal in reporting = %q %v", got, err)
	}
	if err := e.svc.Delete(ctx, e.all, e.ada, eid, created.ID, 3); err != nil {
		t.Fatal(err)
	}
	if list, err := e.svc.List(ctx, e.all, eid); err != nil || len(list) != 0 {
		t.Errorf("after delete = %+v %v", list, err)
	}
	for _, action := range []string{audit.ActionVaultCreate, audit.ActionVaultUpdate, audit.ActionVaultDelete} {
		if _, ok := audittest.Find(t, e.db, action, audit.OutcomeSuccess); !ok {
			t.Errorf("no %s event", action)
		}
	}
	audittest.Verify(t, e.db)
}

func TestPortalEntries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	eid := e.engagement(t, e.acme, lifecycle.Scoping)

	own, err := e.svc.PortalCreate(ctx, e.carol, e.carolA, eid, input("VPN", "vpn-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if own.CreatedVia != vault.ViaPortal || !own.Editable || own.CreatedBy.ID != (id.ID{}) {
		t.Fatalf("portal entry = %+v", own)
	}
	team, err := e.svc.Create(ctx, e.all, e.ada, eid, input("Team", "team-secret"))
	if err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.PortalList(ctx, e.carol, eid)
	if err != nil || len(list) != 2 || !list[0].Editable || list[1].Editable {
		t.Fatalf("portal list = %+v %v", list, err)
	}
	if got, err := e.reveal(t, e.all, eid, own.ID); err != nil || got != "vpn-secret" {
		t.Errorf("team reveals the client's secret = %q %v", got, err)
	}

	// The team's entries are not the client's to change.
	if _, err := e.svc.PortalUpdate(ctx, e.carol, e.carolA, eid, team.ID, 1, input("x", "")); !errors.Is(err, vault.ErrTeamEntry) {
		t.Errorf("update team entry: %v", err)
	}
	if err := e.svc.PortalDelete(ctx, e.carol, e.carolA, eid, team.ID, 1); !errors.Is(err, vault.ErrTeamEntry) {
		t.Errorf("delete team entry: %v", err)
	}
	// Another client sees neither the engagement nor its entries.
	if _, err := e.svc.PortalList(ctx, e.dave, eid); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("dave list: %v", err)
	}
	if _, err := e.svc.PortalCreate(ctx, e.dave, e.carolA, eid, input("x", "y")); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("dave create: %v", err)
	}
	if err := e.svc.PortalDelete(ctx, e.dave, e.carolA, eid, own.ID, 1); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("dave delete: %v", err)
	}
	// A draft engagement is not on the portal.
	draft := e.engagement(t, e.acme, lifecycle.Draft)
	if _, err := e.svc.PortalCreate(ctx, e.carol, e.carolA, draft, input("x", "y")); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("draft create: %v", err)
	}

	up, err := e.svc.PortalUpdate(ctx, e.carol, e.carolA, eid, own.ID, 1, input("VPN 2", "vpn-secret-2"))
	if err != nil || up.Label != "VPN 2" || up.Version != 2 {
		t.Fatalf("portal update = %+v %v", up, err)
	}
	if got, _ := e.reveal(t, e.all, eid, own.ID); got != "vpn-secret-2" {
		t.Errorf("replaced by the client = %q", got)
	}
	e.setState(t, eid, lifecycle.Delivered)
	if list, _ := e.svc.PortalList(ctx, e.carol, eid); len(list) != 2 || list[0].Editable {
		t.Errorf("editable after delivery = %+v", list)
	}
	if _, err := e.svc.PortalUpdate(ctx, e.carol, e.carolA, eid, own.ID, 2, input("x", "")); !errors.Is(err, vault.ErrEngagementState) {
		t.Errorf("update after delivery: %v", err)
	}
	// Deleting stays possible: the client can take a secret back.
	if err := e.svc.PortalDelete(ctx, e.carol, e.carolA, eid, own.ID, 2); err != nil {
		t.Errorf("delete after delivery: %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionVaultCreate, audit.OutcomeSuccess); !ok || ev.Details["via"] == "" {
		t.Errorf("create event = %+v", ev)
	}
}

func TestShredding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	eid := e.engagement(t, e.acme, lifecycle.Testing)
	entry, err := e.svc.Create(ctx, e.all, e.ada, eid, input("App", "close-secret"))
	if err != nil {
		t.Fatal(err)
	}

	// Cancelling the engagement shreds the vault in the transition.
	var version uint32
	if err := e.db.QueryRowContext(ctx, "SELECT version FROM engagements WHERE id = ?", eid).Scan(&version); err != nil {
		t.Fatal(err)
	}
	lc := lifecycle.New(lifecycle.Options{DB: e.db, Audit: e.audit, Keys: audittest.Keyring(t)})
	if err := lc.Transition(ctx, e.all, e.ada, eid, version, lifecycle.TransitionInput{To: string(lifecycle.Cancelled)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.reveal(t, e.all, eid, entry.ID); !errors.Is(err, vault.ErrShredded) {
		t.Errorf("reveal after cancel: %v", err)
	}
	got, err := e.svc.Get(ctx, e.all, eid, entry.ID)
	if err != nil || got.ShreddedAt == nil || got.ShredReason != vault.ShredEngagementClosed || got.SecretSetAt != nil || got.Label != "App" {
		t.Errorf("shredded entry = %+v %v", got, err)
	}
	var sealed, wrapped sql.NullString
	if err := e.db.QueryRowContext(ctx, "SELECT secret_sealed, wrapped_key FROM vault_entries WHERE id = ?", entry.ID).Scan(&sealed, &wrapped); err != nil ||
		sealed.Valid || wrapped.Valid {
		t.Errorf("stored after shred = %v %v %v", sealed.Valid, wrapped.Valid, err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementTransition, audit.OutcomeSuccess); !ok || ev.Details["vault_shredded"] != "1" {
		t.Errorf("transition event = %+v", ev.Details)
	}

	// Purging deletes the entries and counts them.
	var name string
	if err := e.db.QueryRowContext(ctx, "SELECT name, version FROM engagements WHERE id = ?", eid).Scan(&name, &version); err != nil {
		t.Fatal(err)
	}
	if err := lc.Purge(ctx, e.all, e.ada, eid, version, name); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM vault_entries WHERE engagement_id = ?", eid).Scan(&n); err != nil || n != 0 {
		t.Errorf("entries after purge = %d %v", n, err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeSuccess); !ok || ev.Details["vault_entries_deleted"] != "1" {
		t.Errorf("purge event = %+v", ev.Details)
	}
}

func TestExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	eid := e.engagement(t, e.acme, lifecycle.Retest)
	soon := time.Now().Add(time.Hour)
	in := input("Short-lived", "expiring-secret")
	in.ExpiresAt = &soon
	short, err := e.svc.Create(ctx, e.all, e.ada, eid, in)
	if err != nil {
		t.Fatal(err)
	}
	long, err := e.svc.Create(ctx, e.all, e.ada, eid, input("Kept", "kept-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.ShredExpired(ctx); err != nil || n != 0 {
		t.Fatalf("nothing expired yet = %d %v", n, err)
	}
	later := vault.New(vault.Options{DB: e.db, Audit: e.audit, Keys: e.keys, Now: func() time.Time { return soon.Add(time.Minute) }})
	if n, err := later.ShredExpired(ctx); err != nil || n != 1 {
		t.Fatalf("shredded = %d %v", n, err)
	}
	if _, err := e.reveal(t, e.all, eid, short.ID); !errors.Is(err, vault.ErrShredded) {
		t.Errorf("expired reveal: %v", err)
	}
	if got, err := e.reveal(t, e.all, eid, long.ID); err != nil || got != "kept-secret" {
		t.Errorf("kept = %q %v", got, err)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionVaultShred, audit.OutcomeSuccess)
	if !ok || ev.Source != audit.SourceJob || ev.Details["reason"] != vault.ShredExpired {
		t.Errorf("shred event = %+v", ev)
	}
	// A new secret brings the entry back (expiry removed).
	if _, err := e.svc.Update(ctx, e.all, e.ada, eid, short.ID, 2, input("Short-lived", "fresh-secret")); err != nil {
		t.Fatal(err)
	}
	if got, err := e.reveal(t, e.all, eid, short.ID); err != nil || got != "fresh-secret" {
		t.Errorf("restored = %q %v", got, err)
	}
}

func TestLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	eid := e.engagement(t, e.acme, lifecycle.Ready)
	for i := range vault.MaxEntries {
		if _, err := e.svc.Create(ctx, e.all, e.ada, eid, input("E"+string(rune('A'+i%26)), "s")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.PortalCreate(ctx, e.carol, e.carolA, eid, input("x", "y")); !errors.Is(err, vault.ErrTooManyEntries) {
		t.Errorf("one too many: %v", err)
	}
}

func TestRewrap(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	eid := e.engagement(t, e.acme, lifecycle.Testing)
	entry, err := e.svc.Create(ctx, e.all, e.ada, eid, input("App", "rotated-secret"))
	if err != nil {
		t.Fatal(err)
	}
	both, _ := vault.NewKeyring(key(1), key(2))
	rotating := vault.New(vault.Options{DB: e.db, Audit: e.audit, Keys: both})
	status, err := rotating.KeyStatus(ctx)
	if err != nil || len(status) != 2 || status[0].Sealed+status[1].Sealed != 1 {
		t.Fatalf("status = %+v %v", status, err)
	}
	res, err := rotating.Rewrap(ctx)
	if err != nil || res.Rewrapped != 1 || res.Failed != 0 {
		t.Fatalf("rewrap = %+v %v", res, err)
	}
	onlyNew, _ := vault.NewKeyring(key(2))
	after := vault.New(vault.Options{DB: e.db, Audit: e.audit, Keys: onlyNew})
	s, err := after.Reveal(ctx, e.all, e.ada, eid, entry.ID)
	if err != nil || s.Reveal() != "rotated-secret" {
		t.Errorf("reveal with the new key only = %v", err)
	}
	// Without the key that wrapped it, a reveal fails closed.
	if _, err := e.svc.Reveal(ctx, e.all, e.ada, eid, entry.ID); !errors.Is(err, vault.ErrUnknownKey) {
		t.Errorf("reveal with the old key only: %v", err)
	}
}

// TestSecretNeverLeaks stores a canary secret through both surfaces and
// searches every place a secret could end up besides a reveal: the
// descriptions both surfaces return, the report data, the application and
// audit logs, and every column of every table.
func TestSecretNeverLeaks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	const canary = "c4nary-5ecret-d1d8"
	const labelCanary = "lbl-canary-77e1"
	eid := e.engagement(t, e.acme, lifecycle.Testing)
	internal, err := e.svc.Create(ctx, e.all, e.ada, eid, input(labelCanary, canary+"-internal"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.PortalCreate(ctx, e.carol, e.carolA, eid, input(labelCanary, canary+"-portal")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Update(ctx, e.all, e.ada, eid, internal.ID, 1, input(labelCanary, canary+"-replaced")); err != nil {
		t.Fatal(err)
	}
	// A failing request must not echo the secret either.
	bad := input("", canary+"-invalid")
	if _, err := e.svc.Create(ctx, e.all, e.ada, eid, bad); err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("invalid input error = %v", err)
	}
	if s, err := e.svc.Reveal(ctx, e.all, e.ada, eid, internal.ID); err != nil || s.Reveal() != canary+"-replaced" {
		t.Fatalf("reveal = %v", err)
	}

	var outputs []string
	// Descriptions are printed with every field (the portal ones have no
	// user references, which JSON cannot encode); the report data is the
	// JSON the renderer gets.
	add := func(what string, v any) { outputs = append(outputs, fmt.Sprintf("%s: %+v", what, v)) }
	list, _ := e.svc.List(ctx, e.all, eid)
	add("internal list", list)
	one, _ := e.svc.Get(ctx, e.all, eid, internal.ID)
	add("internal get", one)
	plist, _ := e.svc.PortalList(ctx, e.carol, eid)
	add("portal list", plist)
	snap, err := report.NewBuilder(e.db).Snapshot(ctx, e.all, eid, time.Now(), report.Options{IncludeAuthorizations: true})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, "report data: "+string(data))
	for _, ev := range audittest.Events(t, e.db) {
		add("audit "+ev.Action, ev)
	}
	outputs = append(outputs, "logs: "+e.logs.String())
	for _, out := range outputs {
		if strings.Contains(out, canary) {
			t.Errorf("secret in %s", out)
		}
	}
	// The report never shows the vault, not even its descriptions; the
	// audit log carries IDs and codes only.
	for _, out := range outputs {
		if strings.HasPrefix(out, "report data") || strings.HasPrefix(out, "audit ") || strings.HasPrefix(out, "logs") {
			if strings.Contains(out, labelCanary) {
				t.Errorf("vault label in %.200s", out)
			}
		}
	}

	// No column of any table holds the secret in clear text.
	rows, err := e.db.QueryContext(ctx, `SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = DATABASE() AND data_type IN ('char','varchar','text','mediumtext','longtext','tinytext',
		'binary','varbinary','blob','mediumblob','longblob','tinyblob','json')`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var cols [][2]string
	for rows.Next() {
		var c [2]string
		if err := rows.Scan(&c[0], &c[1]); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(cols) < 50 {
		t.Fatalf("only %d text columns found", len(cols))
	}
	for _, c := range cols {
		var n int
		q := "SELECT COUNT(*) FROM `" + c[0] + "` WHERE INSTR(CAST(`" + c[1] + "` AS BINARY), CAST(? AS BINARY)) > 0"
		if err := e.db.QueryRowContext(ctx, q, canary).Scan(&n); err != nil {
			t.Fatalf("%s.%s: %v", c[0], c[1], err)
		}
		if n > 0 {
			t.Errorf("the secret is stored in clear in %s.%s", c[0], c[1])
		}
	}
}

// When the client gives or replaces a credential, the engagement's active
// team gets a link to the engagement, never the label or the secret.
// A change of the label alone tells nobody.
func TestPortalCredentialNotifiesTheTeam(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	outbox := &mailtest.Outbox{}
	mailer := mailtest.New(t, e.db, outbox)
	svc := vault.New(vault.Options{DB: e.db, Audit: e.audit, Keys: e.keys, Mail: mailer})
	drain := func() { mailtest.Drain(t, e.db, map[string]jobs.Handler{mail.JobKind: mailer.Send}) }
	eid := e.engagement(t, e.acme, lifecycle.Testing)
	assign := func(email string, role identity.Role) id.ID {
		uid, _ := id.New()
		if err := e.q.CreateUser(ctx, store.CreateUserParams{ID: uid, Email: email, DisplayName: "T", Role: string(role)}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.q.AddAssignment(ctx, store.AddAssignmentParams{EngagementID: eid, UserID: uid}); err != nil {
			t.Fatal(err)
		}
		return uid
	}
	assign("tess@example.test", identity.RolePentester)
	gone := assign("gone@example.test", identity.RolePentester)
	if _, err := e.db.ExecContext(ctx, "UPDATE users SET deactivated_at = NOW(6) WHERE id = ?", gone); err != nil {
		t.Fatal(err)
	}

	entry, err := svc.PortalCreate(ctx, e.carol, e.carolA, eid, input("Domain admin", "hunter2-secret"))
	if err != nil {
		t.Fatal(err)
	}
	drain()
	msgs := outbox.Messages()
	if len(msgs) != 1 || msgs[0].To != "tess@example.test" {
		t.Fatalf("messages = %+v", msgs)
	}
	if msgs[0].Link() != mailtest.InternalOrigin+"/engagements/"+eid.String() {
		t.Fatalf("link = %q", msgs[0].Link())
	}
	for _, leak := range []string{"Domain admin", "hunter2", "admin", e.acme.String(), "Web "} {
		if strings.Contains(msgs[0].Raw, leak) {
			t.Fatalf("message contains %q:\n%s", leak, msgs[0].Raw)
		}
	}

	// The label alone: nobody is told.
	up, err := svc.PortalUpdate(ctx, e.carol, e.carolA, eid, entry.ID, entry.Version, input("Domain admin 2", ""))
	if err != nil {
		t.Fatal(err)
	}
	drain()
	if n := len(outbox.Messages()); n != 1 {
		t.Fatalf("label change sent mail: %d messages", n)
	}
	// A new secret: the team is told again.
	if _, err := svc.PortalUpdate(ctx, e.carol, e.carolA, eid, entry.ID, up.Version, input("Domain admin 2", "new-secret-1")); err != nil {
		t.Fatal(err)
	}
	drain()
	if n := len(outbox.Messages()); n != 2 {
		t.Fatalf("replaced secret: %d messages", n)
	}
	// The team's own entries tell nobody.
	if _, err := svc.Create(ctx, e.all, e.ada, eid, input("Team entry", "team-secret")); err != nil {
		t.Fatal(err)
	}
	drain()
	if n := len(outbox.Messages()); n != 2 {
		t.Fatalf("team entry sent mail: %d messages", n)
	}
}
