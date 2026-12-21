package retest

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// PortalRetest is a round as the portal shows it.
type PortalRetest struct {
	ID     id.ID
	Number int
	State  State
	// Note is the client's own note: empty for a round the team created.
	Note string
	// RequestedByName is the client's own person: empty for the team.
	RequestedByName string
	RequestedVia    string
	RequestedAt     time.Time
	StartedAt       *time.Time
	ClosedAt        *time.Time
	// CloseReason is the team's reason of a decline or cancellation.
	CloseReason string
	Version     uint32
	// Withdrawable: the client may withdraw the request now.
	Withdrawable bool
	Findings     []PortalFinding
}

// PortalFinding is a finding of a round as the newest published version
// shows it, with the result once the round is completed.
type PortalFinding struct {
	ID       id.ID
	Ref      int
	Title    string
	Severity string
	Result   Result
}

// PortalList returns the rounds of an engagement of the portal user's
// client, newest first. A finding that no published version contains any
// more is left out of its round.
func (s *Service) PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]PortalRetest, error) {
	return portalList(ctx, s.q, sc, eid)
}

func portalList(ctx context.Context, q *store.Queries, sc policy.PortalScope, eid id.ID) ([]PortalRetest, error) {
	cid := id.NullID{ID: sc.ClientID(), Valid: true}
	if _, err := q.PortalGetEngagement(ctx, store.PortalGetEngagementParams{ID: eid, PortalClientID: cid}); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := q.PortalListRetests(ctx, store.PortalListRetestsParams{EngagementID: eid, PortalClientID: cid, Limit: MaxRetests})
	if err != nil {
		return nil, fmt.Errorf("listing retests: %w", err)
	}
	published, err := q.PortalListPublishedFindings(ctx, store.PortalListPublishedFindingsParams{
		EngagementID: eid, PortalClientID: cid, Limit: maxPortalRows,
	})
	if err != nil {
		return nil, fmt.Errorf("listing published findings: %w", err)
	}
	// The newest published version comes first for every finding.
	shown := map[id.ID]PortalFinding{}
	for _, p := range published {
		if _, ok := shown[p.FindingID]; !ok {
			shown[p.FindingID] = PortalFinding{ID: p.FindingID, Ref: int(p.Ref), Title: p.Title, Severity: p.Severity}
		}
	}
	members, err := q.PortalListRetestFindings(ctx, store.PortalListRetestFindingsParams{
		EngagementID: eid, PortalClientID: cid, Limit: maxPortalRows,
	})
	if err != nil {
		return nil, fmt.Errorf("listing retest findings: %w", err)
	}
	byRetest := map[id.ID][]store.PortalListRetestFindingsRow{}
	for _, m := range members {
		byRetest[m.RetestID] = append(byRetest[m.RetestID], m)
	}
	out := make([]PortalRetest, 0, len(rows))
	for _, r := range rows {
		pr := PortalRetest{
			ID: r.ID, Number: int(r.Number), State: State(r.State), RequestedVia: string(r.RequestedVia),
			RequestedAt: r.RequestedAt.UTC(), StartedAt: timeOf(r.StartedAt), ClosedAt: timeOf(r.ClosedAt),
			CloseReason: r.CloseReason, Version: r.Version, Findings: []PortalFinding{},
		}
		if pr.RequestedVia == SurfacePortal {
			pr.Note, pr.RequestedByName = r.Note, r.RequestedByName
			pr.Withdrawable = pr.State == StateRequested
		}
		for _, m := range byRetest[r.ID] {
			f, ok := shown[m.FindingID]
			if !ok {
				continue
			}
			if pr.State == StateCompleted {
				f.Result = Result(m.Result.String)
			}
			pr.Findings = append(pr.Findings, f)
		}
		sortFindings(pr.Findings)
		out = append(out, pr)
	}
	return out, nil
}

func sortFindings(fs []PortalFinding) {
	slices.SortFunc(fs, func(a, b PortalFinding) int {
		return cmp.Or(cmp.Compare(a.Ref, b.Ref), strings.Compare(a.Title, b.Title))
	})
}

func portalGet(ctx context.Context, q *store.Queries, sc policy.PortalScope, eid, rid id.ID) (PortalRetest, error) {
	all, err := portalList(ctx, q, sc, eid)
	if err != nil {
		return PortalRetest{}, err
	}
	for _, r := range all {
		if r.ID == rid {
			return r, nil
		}
	}
	return PortalRetest{}, ErrNotFound
}

// portalLock locks an engagement of the portal user's client.
func portalLock(ctx context.Context, q *store.Queries, sc policy.PortalScope, eid id.ID) (lifecycle.State, error) {
	e, err := q.PortalLockEngagement(ctx, store.PortalLockEngagementParams{ID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true}})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("locking engagement: %w", err)
	}
	return lifecycle.State(e.State), nil
}

// PortalRequest requests a round of published findings of an engagement of
// the portal user's client.
func (s *Service) PortalRequest(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid id.ID, in Input) (PortalRetest, error) {
	var rid id.ID
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := portalLock(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		rid, err = s.create(ctx, q, record, a, eid, st, in, SurfacePortal)
		return err
	})
	if err != nil {
		return PortalRetest{}, err
	}
	return portalGet(ctx, s.q, sc, eid, rid)
}

// PortalWithdraw withdraws a round the client requested, last read at
// version, before the team starts it: it is cancelled without a reason.
func (s *Service) PortalWithdraw(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, rid id.ID, version uint32) (PortalRetest, error) {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := portalLock(ctx, q, sc, eid); err != nil {
			return err
		}
		r, err := q.LockRetest(ctx, store.LockRetestParams{ID: rid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking retest: %w", err)
		}
		if r.Version != version {
			return ErrVersionMismatch
		}
		if State(r.State) != StateRequested || string(r.RequestedVia) != SurfacePortal {
			return ErrState
		}
		at := s.now().UTC()
		if err := q.CloseRetest(ctx, store.CloseRetestParams{
			State: store.RetestsStateCancelled, ClosedBy: id.NullID{ID: a.UserID, Valid: true}, ClosedAt: sql.NullTime{Time: at, Valid: true},
			ID: rid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("withdrawing retest: %w", err)
		}
		tid, err := timeline(ctx, q, a, eid, rid, lifecycle.KindRetestCancelled, nil, "", at)
		if err != nil {
			return err
		}
		record(a.Event(audit.ActionRetestCancel, audit.OutcomeSuccess, eid, map[string]string{
			"retest_id": rid.String(), "number": fmt.Sprint(r.Number), "surface": SurfacePortal, "timeline_event_id": tid.String(),
		}))
		return nil
	})
	if err != nil {
		return PortalRetest{}, err
	}
	return portalGet(ctx, s.q, sc, eid, rid)
}
