//go:build integration

package settings_test

import (
	"errors"
	"os"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/settings"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

// TestSettings: the migration creates the defaults; a change needs the
// current version, is audited with its new value, and an unchanged value
// writes nothing.
func TestSettings(t *testing.T) {
	t.Parallel()
	pool := mysqlServer.AppDB(t)
	ctx := t.Context()
	svc := settings.New(settings.Options{DB: pool, Audit: audittest.New(t, pool, nil, nil)})
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.New(pool).CreateUser(ctx, store.CreateUserParams{
		ID: uid, Email: "ada@example.test", DisplayName: "ada", Role: string(identity.RoleAdmin),
	}); err != nil {
		t.Fatal(err)
	}
	ada := audit.Actor{UserID: uid, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}

	s, err := svc.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.ReviewRequired || s.UpdatedBy != nil || s.Version == 0 {
		t.Fatalf("defaults = %+v", s)
	}
	if _, err := svc.Update(ctx, ada, s.Version+1, settings.Input{ReviewRequired: true}); !errors.Is(err, settings.ErrVersionMismatch) {
		t.Errorf("stale update = %v", err)
	}
	on, err := svc.Update(ctx, ada, s.Version, settings.Input{ReviewRequired: true})
	if err != nil {
		t.Fatal(err)
	}
	if !on.ReviewRequired || on.Version != s.Version+1 || on.UpdatedBy == nil || on.UpdatedBy.ID != uid || on.UpdatedBy.Name != "ada" {
		t.Errorf("updated = %+v", on)
	}
	ev, ok := audittest.Find(t, pool, audit.ActionSettingsUpdate, audit.OutcomeSuccess)
	if !ok || ev.ActorID != uid || ev.Details["changed"] != "review_required" || ev.Details["review_required"] != "true" {
		t.Errorf("event = %+v", ev)
	}
	// The same value again: no new version, no event.
	same, err := svc.Update(ctx, ada, on.Version, settings.Input{ReviewRequired: true})
	if err != nil || same.Version != on.Version {
		t.Errorf("unchanged = %+v %v", same, err)
	}
	n := 0
	for _, x := range audittest.Events(t, pool) {
		if x.Action == audit.ActionSettingsUpdate {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d settings events", n)
	}
	audittest.Verify(t, pool)
}
