package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
)

// fakeRetention serves Plan and Tombstones; the rest is noLifecycle.
type fakeRetention struct {
	noLifecycle
	plan       []lifecycle.Candidate
	tombstones []lifecycle.TombstoneRecord
	err        error
	gotDays    *int
}

func (f fakeRetention) Plan(_ context.Context, days int) ([]lifecycle.Candidate, error) {
	*f.gotDays = days
	return f.plan, f.err
}

func (f fakeRetention) Tombstones(context.Context) ([]lifecycle.TombstoneRecord, error) {
	return f.tombstones, nil
}

// TestRetentionStatus: admins see the setting, due and upcoming
// engagements and the recent purges with their reports; a retention purge
// has no user.
func TestRetentionStatus(t *testing.T) {
	t.Parallel()
	const path = "/api/internal/system/retention"
	now := time.Now().UTC()
	due, upcoming := mustID("01900000-0000-7000-8000-0000000000a1"), mustID("01900000-0000-7000-8000-0000000000a2")
	manual, auto := mustID("01900000-0000-7000-8000-0000000000a3"), mustID("01900000-0000-7000-8000-0000000000a4")
	ada := mustID("01900000-0000-7000-8000-0000000000a5")
	days := 0
	fake := fakeRetention{
		gotDays: &days,
		plan: []lifecycle.Candidate{
			{ID: due, Name: "Old", Client: "ACME", Owner: "Pete", State: lifecycle.Closed, ChangedAt: now.Add(-48 * time.Hour), DueAt: now.Add(-time.Hour)},
			{ID: upcoming, Name: "New", Client: "ACME", Owner: "Pete", State: lifecycle.Cancelled, ChangedAt: now, DueAt: now.Add(24 * time.Hour)},
		},
		tombstones: []lifecycle.TombstoneRecord{
			{ID: auto, Name: "Auto", Client: "ACME", At: now, Report: lifecycle.PurgeReport{
				Mode: lifecycle.PurgeRetention, RetentionDays: 180, Deleted: map[string]int64{"files": 2}, Files: 2,
				Blobs: &lifecycle.BlobOutcome{Removed: 1, Failed: 1},
			}},
			{
				ID: manual, Name: "Manual", Client: "ACME", At: now.Add(-time.Hour), By: lifecycle.Ref{ID: ada, Name: "Ada"},
				Report: lifecycle.PurgeReport{Mode: lifecycle.PurgeManual, Deleted: map[string]int64{}},
			},
		},
	}
	auth := newFakeAuth()
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: auth, Auth: auth, SPA: testSPA(), Lifecycle: fake,
		Retention: RetentionConfig{EvidenceDays: 30, DryRun: true},
	})
	e := &authEnv{h: s.Handler(), fake: auth, srv: s}
	rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	var got internalapi.RetentionStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if days != 30 || got.EvidenceDays != 30 || !got.DryRun || len(got.Candidates) != 2 || len(got.Purged) != 2 {
		t.Fatalf("got %s (plan asked for %d days)", rec.Body, days)
	}
	if c := got.Candidates[0]; c.Id != due || !c.Due || c.State != internalapi.EngagementStateClosed || c.OwnerName != "Pete" {
		t.Errorf("due candidate = %+v", c)
	}
	if c := got.Candidates[1]; c.Id != upcoming || c.Due {
		t.Errorf("upcoming candidate = %+v", c)
	}
	a := got.Purged[0]
	if a.Mode != internalapi.PurgeModeRetention || a.By != nil || a.Report.RetentionDays == nil ||
		*a.Report.RetentionDays != 180 || a.Report.Blobs == nil || a.Report.Blobs.Failed != 1 || a.Report.Deleted["files"] != 2 {
		t.Errorf("retention purge = %s", rec.Body)
	}
	if m := got.Purged[1]; m.Mode != internalapi.PurgeModeManual || m.By == nil || m.By.Id != ada || m.Report.RetentionDays != nil {
		t.Errorf("manual purge = %+v", m)
	}

	// A failure answers 500 without details.
	fake.err = errors.New("db down at 10.0.0.5")
	s = New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: auth, Auth: auth, SPA: testSPA(), Lifecycle: fake, Retention: RetentionConfig{EvidenceDays: 30},
	})
	e = &authEnv{h: s.Handler(), fake: auth, srv: s}
	if rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdmin)); rec.Code != http.StatusInternalServerError {
		t.Errorf("failure: status %d %s", rec.Code, rec.Body)
	}
}
