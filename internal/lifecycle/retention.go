package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// Retention: a closed or cancelled engagement is purged
// automatically retention.evidence_days after its last state change. 0
// turns the automatic purge off; the manual purge stays.

// Modes of a purge, recorded in its report.
const (
	// PurgeManual is an admin's purge (with password and typed name).
	PurgeManual = "manual"
	// PurgeRetention is the retention loop's purge.
	PurgeRetention = "retention"
)

// Limits of the retention loop and its lists.
const (
	// MaxPurgesPerRun bounds one run of the retention loop; the rest waits
	// for the next run, so a backlog never holds the database for long.
	MaxPurgesPerRun = 20
	// UpcomingDays is how far ahead Plan looks.
	UpcomingDays = 30
	// MaxPlan bounds Plan.
	MaxPlan = 500
	// MaxTombstones bounds Tombstones.
	MaxTombstones = 100
)

// PurgeReport is what a tombstone keeps about its purge: counts only,
// never names or content.
type PurgeReport struct {
	// Mode is PurgeManual or PurgeRetention.
	Mode string `json:"mode"`
	// RetentionDays is the retention period of a retention purge.
	RetentionDays int `json:"retention_days,omitempty"`
	// Deleted counts the deleted rows per kind ("findings", "files", …).
	Deleted map[string]int64 `json:"deleted"`
	// Files is the number of stored files whose blobs were to be removed.
	Files int `json:"files"`
	// Blobs is the outcome of the blob removal after the commit; nil when it
	// did not run (no storage, or the server stopped in between: the orphan
	// sweeper removes them then).
	Blobs *BlobOutcome `json:"blobs,omitempty"`
}

// BlobOutcome counts the blob removals of a purge.
type BlobOutcome struct {
	Removed int `json:"removed"`
	Failed  int `json:"failed"`
}

func (r PurgeReport) marshal() ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("encoding purge report: %w", err)
	}
	return b, nil
}

// ParsePurgeReport decodes the stored report of a tombstone. Every
// tombstone has one (the database enforces it).
func ParsePurgeReport(raw []byte) (PurgeReport, error) {
	var r PurgeReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return PurgeReport{}, fmt.Errorf("decoding purge report: %w", err)
	}
	if r.Mode != PurgeManual && r.Mode != PurgeRetention {
		return PurgeReport{}, fmt.Errorf("decoding purge report: unknown mode %q", r.Mode)
	}
	return r, nil
}

// Candidate is a closed or cancelled engagement and the end of its
// retention period.
type Candidate struct {
	ID     id.ID
	Name   string
	Client string
	Owner  string
	State  State
	// ChangedAt is when it was closed or cancelled.
	ChangedAt time.Time
	// DueAt is ChangedAt plus the retention period.
	DueAt time.Time
}

// Due reports whether the retention period of c ended at now.
func (c Candidate) Due(now time.Time) bool { return !c.DueAt.After(now) }

// retention returns the period of days.
func retention(days int) time.Duration { return time.Duration(days) * 24 * time.Hour }

// Plan returns the closed and cancelled engagements whose retention period
// of days ends within UpcomingDays, the overdue ones first (at most
// MaxPlan). With days 0 nothing is purged automatically: it returns nil.
func (s *Service) Plan(ctx context.Context, days int) ([]Candidate, error) {
	if days <= 0 {
		return nil, nil
	}
	return s.candidates(ctx, s.now().UTC(), days, retention(UpcomingDays), MaxPlan)
}

func (s *Service) candidates(ctx context.Context, now time.Time, days int, ahead time.Duration, limit int32) ([]Candidate, error) {
	horizon := now.Add(ahead - retention(days))
	rows, err := s.q.ListPurgeCandidates(ctx, store.ListPurgeCandidatesParams{
		Horizon: sql.NullTime{Time: horizon, Valid: true}, Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("listing purge candidates: %w", err)
	}
	out := make([]Candidate, 0, len(rows))
	for _, r := range rows {
		if !r.StateChangedAt.Valid { // unreachable: a closure sets it
			continue
		}
		out = append(out, Candidate{
			ID: r.ID, Name: r.Name, Client: r.ClientName, Owner: r.OwnerName, State: State(r.State),
			ChangedAt: r.StateChangedAt.Time, DueAt: r.StateChangedAt.Time.Add(retention(days)),
		})
	}
	return out, nil
}

// TombstoneRecord is a purged engagement with the report of its purge.
type TombstoneRecord struct {
	ID     id.ID
	Name   string
	Client string
	At     time.Time
	// By is the admin who purged it; zero for the retention purge.
	By     Ref
	Report PurgeReport
}

// Tombstones returns the most recent purges, newest first (at most
// MaxTombstones). Admin-only: the route decides.
func (s *Service) Tombstones(ctx context.Context) ([]TombstoneRecord, error) {
	rows, err := s.q.ListTombstones(ctx, MaxTombstones)
	if err != nil {
		return nil, fmt.Errorf("listing tombstones: %w", err)
	}
	out := make([]TombstoneRecord, 0, len(rows))
	for _, r := range rows {
		report, err := ParsePurgeReport(r.PurgeReport)
		if err != nil {
			return nil, fmt.Errorf("tombstone %s: %w", r.ID, err)
		}
		t := TombstoneRecord{
			ID: r.ID, Name: r.Name, Client: r.ClientName.String, At: r.PurgedAt.Time,
			Report: report,
		}
		if r.PurgedBy.Valid {
			t.By = Ref{ID: r.PurgedBy.ID, Name: r.PurgerName.String}
		}
		out = append(out, t)
	}
	return out, nil
}

// PurgeDue purges the engagements whose retention period of days has
// ended, at most MaxPurgesPerRun, each in its own transaction, and returns
// how many it purged. In a dry run it purges nothing, logs each one it would
// purge and returns how many are due. With days 0 it does nothing.
//
// Closed and cancelled are final states, but an engagement listed here may
// be purged by an admin or deleted before its turn: it is checked again
// under its lock and skipped. A failure stops the run; the next run starts
// again from the oldest.
func (s *Service) PurgeDue(ctx context.Context, days int, dryRun bool) (int, error) {
	if days <= 0 {
		return 0, nil
	}
	now := s.now().UTC()
	due, err := s.candidates(ctx, now, days, 0, MaxPurgesPerRun)
	if err != nil {
		return 0, err
	}
	if dryRun {
		for _, c := range due {
			s.log.InfoContext(ctx, "retention: engagement due for purge (dry run, nothing deleted)",
				slog.String("engagement_id", c.ID.String()), slog.String("state", string(c.State)),
				slog.Time("changed_at", c.ChangedAt), slog.Time("due_at", c.DueAt))
		}
		return len(due), nil
	}
	n := 0
	for _, c := range due {
		ok, err := s.purgeExpired(ctx, c.ID, now.Add(-retention(days)), days)
		if err != nil {
			return n, fmt.Errorf("purging engagement %s: %w", c.ID, err)
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// retentionActor is the actor of the retention purge: a job without a user.
var retentionActor = audit.Actor{Source: audit.SourceJob}

// purgeExpired purges engagement eid if it is still closed or cancelled
// and was last changed at or before cutoff. It reports whether it did.
func (s *Service) purgeExpired(ctx context.Context, eid id.ID, cutoff time.Time, days int) (bool, error) {
	var fids []id.ID
	var report PurgeReport
	purged := false
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		sc := policy.RetentionScope(eid)
		row, err := q.LockEngagementForChange(ctx, store.LockEngagementForChangeParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
		if errors.Is(err, sql.ErrNoRows) {
			return nil // deleted meanwhile
		}
		if err != nil {
			return fmt.Errorf("locking engagement: %w", err)
		}
		state := State(row.State)
		if !Purgeable(state) || !row.StateChangedAt.Valid || row.StateChangedAt.Time.After(cutoff) {
			return nil
		}
		fids, report, err = s.purgeLocked(ctx, q, record, retentionActor, eid, state,
			PurgeReport{Mode: PurgeRetention, RetentionDays: days})
		purged = err == nil
		return err
	})
	if err != nil {
		return false, err
	}
	if purged {
		s.removeBlobs(ctx, retentionActor, eid, fids, report)
		s.log.InfoContext(ctx, "retention: engagement purged",
			slog.String("engagement_id", eid.String()), slog.Int("files", len(fids)))
	}
	return purged, nil
}

// RunRetention runs PurgeDue once at start and then every interval until
// ctx ends.
func (s *Service) RunRetention(ctx context.Context, interval time.Duration, days int, dryRun bool) {
	if days <= 0 {
		s.log.InfoContext(ctx, "retention: automatic purge is off (retention.evidence_days: 0)")
		return
	}
	run := func() {
		n, err := s.PurgeDue(ctx, days, dryRun)
		switch {
		case err != nil && ctx.Err() == nil:
			s.log.WarnContext(ctx, "retention purge failed", slog.Int("purged", n), slog.String("error", err.Error()))
		case n > 0 && !dryRun:
			s.log.InfoContext(ctx, "retention purge finished", slog.Int("purged", n))
		}
	}
	run()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}
