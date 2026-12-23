//go:build integration

package search_test

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/search"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

func scopeOf(t *testing.T, uid id.ID, role identity.Role) policy.InternalScope {
	t.Helper()
	sc, ok := policy.InternalScopeFor(identity.Principal{UserID: uid, Role: role, State: identity.StateFull})
	if !ok {
		t.Fatalf("no scope for %s", role)
	}
	return sc
}

// TestSearchStaysInScope plants a unique word in a foreign engagement, its
// finding and its client, and one in the pentester's own: the pentester
// finds only their own, the admin both, and nobody a purged engagement.
// Library templates are organization-wide.
func TestSearchStaysInScope(t *testing.T) {
	t.Parallel()
	pool := mysqlServer.AppDB(t)
	ctx := t.Context()
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	user := func(email string, role identity.Role) id.ID {
		uid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.New(pool).CreateUser(ctx, store.CreateUserParams{
			ID: uid, Email: email, DisplayName: strings.Split(email, "@")[0], Role: string(role),
		}); err != nil {
			t.Fatal(err)
		}
		return uid
	}
	adaID, peteID, paulID := user("ada@example.test", identity.RoleAdmin), user("pete@example.test", identity.RolePentester),
		user("paul@example.test", identity.RolePentester)
	ada := audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	adaSc, peteSc := scopeOf(t, adaID, identity.RoleAdmin), scopeOf(t, peteID, identity.RolePentester)

	cls := clients.New(clients.Options{DB: pool, Audit: rec})
	engs := engagements.New(engagements.Options{DB: pool, Audit: rec})
	fnd := findings.New(findings.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t)})
	engagement := func(client, name, description string, owner id.ID) id.ID {
		cl, err := cls.Create(ctx, adaSc, ada, clients.ClientInput{Name: client})
		if err != nil {
			t.Fatal(err)
		}
		g, err := engs.Create(ctx, adaSc, ada, engagements.NewEngagement{ClientID: cl.ID, Name: name, Description: description, OwnerID: owner})
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	own := engagement("Ownclient Ltd", "Portal review", "Covers the zanzibarite portal.", peteID)
	foreign := engagement("Xylophonix Corp", "Xylophonix intranet", "Covers the quuxbarion service.", paulID)
	purged := engagement("Gone Ltd", "Vanished app", "Covers the quuxbarion archive.", peteID)
	if _, err := fnd.Create(ctx, adaSc, ada, foreign, findings.Input{
		Title: "Weak session handling", Severity: "high", Description: "The quuxbarion endpoint keeps sessions forever.",
	}); err != nil {
		t.Fatal(err)
	}
	ownFinding, err := fnd.Create(ctx, peteSc, audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}, own,
		findings.Input{Title: "Zanzibarite login bypass", Severity: "critical", Impact: "Anyone signs in."})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.ExecContext(ctx, `UPDATE engagements SET state = 'purged', purged_at = NOW(6), client_name = 'Gone Ltd', purge_report = '{"mode":"manual","deleted":{},"files":0}' WHERE id = ?`, purged); err != nil {
		t.Fatal(err)
	}
	lib := library.New(library.Options{DB: pool, Audit: rec, Locales: []string{"en"}})
	tpl, err := lib.Create(ctx, ada, library.NewTemplate{
		Classification: library.Classification{Severity: findings.SeverityInput{Severity: "medium"}},
		Text:           findings.TextInput{Title: "Generic quuxbarion leak", Recommendation: "Rotate the quuxbarion keys."},
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := search.New(pool)
	ids := func(r search.Results) map[search.Kind][]id.ID {
		out := map[search.Kind][]id.ID{}
		for _, it := range r.Items {
			out[it.Kind] = append(out[it.Kind], it.ID)
		}
		return out
	}

	// The foreign word: the pentester sees only the shared library template.
	res, err := svc.Search(ctx, peteSc, "quuxbarion", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res); len(res.Items) != 1 || len(got[search.KindTemplate]) != 1 || got[search.KindTemplate][0] != tpl.ID {
		t.Errorf("pentester, foreign word: %+v", res.Items)
	}
	for _, q := range []string{"xylophonix", "Xylophonix Corp", "\"weak session\""} {
		res, err := svc.Search(ctx, peteSc, q, nil)
		if err != nil || len(res.Items) != 0 || len(res.More) != 0 {
			t.Errorf("pentester, %q: %v %+v", q, err, res.Items)
		}
	}

	// The admin finds the foreign engagement, finding, client and template,
	// but nothing purged.
	res, err = svc.Search(ctx, adaSc, "quuxbarion", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := ids(res)
	if len(got[search.KindEngagement]) != 1 || got[search.KindEngagement][0] != foreign || len(got[search.KindFinding]) != 1 ||
		len(got[search.KindTemplate]) != 1 {
		t.Errorf("admin, foreign word: %+v", res.Items)
	}
	for _, it := range res.Items {
		if it.ID == purged || (it.EngagementID != nil && *it.EngagementID == purged) {
			t.Errorf("purged engagement found: %+v", it)
		}
		if it.Kind == search.KindFinding && (it.Field != "description" || !strings.Contains(it.Excerpt, "quuxbarion") ||
			it.EngagementName != "Xylophonix intranet") {
			t.Errorf("finding hit: %+v", it)
		}
	}
	if res, err := svc.Search(ctx, adaSc, "xylophonix", []search.Kind{search.KindClient}); err != nil || len(res.Items) != 1 ||
		res.Items[0].Kind != search.KindClient {
		t.Errorf("admin, client: %v %+v", err, res.Items)
	}

	// The own word: the pentester's engagement, finding and client.
	res, err = svc.Search(ctx, peteSc, "zanzib", nil)
	if err != nil {
		t.Fatal(err)
	}
	got = ids(res)
	if len(got[search.KindEngagement]) != 1 || got[search.KindEngagement][0] != own || len(got[search.KindFinding]) != 1 ||
		got[search.KindFinding][0] != ownFinding.ID {
		t.Errorf("pentester, own word: %+v", res.Items)
	}
	if res, err := svc.Search(ctx, peteSc, "ownclient", []search.Kind{search.KindClient}); err != nil || len(res.Items) != 1 {
		t.Errorf("pentester, own client: %v %+v", err, res.Items)
	}

	// Short words and stopwords are reported, not searched.
	res, err = svc.Search(ctx, peteSc, "an the zanzibarite", nil)
	if err != nil || len(res.Ignored) != 2 || len(res.Words) != 1 || len(res.Items) == 0 {
		t.Errorf("ignored words: %v %+v", err, res)
	}
	var fe *search.FieldError
	if _, err := svc.Search(ctx, peteSc, "zanzibarite", []search.Kind{"comment"}); !errors.As(err, &fe) || fe.Field != "kinds" {
		t.Errorf("unknown kind: %v", err)
	}
}

// TestSearchCapsEachKind reports more than PerKind hits of a kind.
func TestSearchCapsEachKind(t *testing.T) {
	t.Parallel()
	pool := mysqlServer.AppDB(t)
	ctx := t.Context()
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.New(pool).CreateUser(ctx, store.CreateUserParams{ID: uid, Email: "ada@example.test", DisplayName: "ada", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	ada := audit.Actor{UserID: uid, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	sc := scopeOf(t, uid, identity.RoleAdmin)
	cls := clients.New(clients.Options{DB: pool, Audit: rec})
	for i := range search.PerKind + 2 {
		if _, err := cls.Create(ctx, sc, ada, clients.ClientInput{Name: "Plentiful client " + string(rune('A'+i))}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := search.New(pool).Search(ctx, sc, "plentiful", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != search.PerKind || len(res.More) != 1 || res.More[0] != search.KindClient {
		t.Errorf("items = %d, more = %v", len(res.Items), res.More)
	}
}
