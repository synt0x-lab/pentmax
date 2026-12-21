package roe

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Window is an agreed testing window: testing may happen from StartsAt
// (inclusive) until EndsAt (exclusive).
type Window struct {
	ID        id.ID
	StartsAt  time.Time
	EndsAt    time.Time
	Notes     string
	Version   uint32
	CreatedAt time.Time
	UpdatedAt time.Time
}

// WindowInput is a new or changed testing window.
type WindowInput struct {
	StartsAt time.Time
	EndsAt   time.Time
	Notes    string
}

// Contains reports whether t lies within the window.
func (w Window) Contains(t time.Time) bool {
	return !t.Before(w.StartsAt) && t.Before(w.EndsAt)
}

// ListWindows returns the testing windows of an engagement in time order.
func (s *Service) ListWindows(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Window, error) {
	if err := checkEngagement(ctx, s.q, sc, eid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListTestingWindows(ctx, store.ListTestingWindowsParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxWindows,
	})
	if err != nil {
		return nil, fmt.Errorf("listing testing windows: %w", err)
	}
	out := make([]Window, 0, len(rows))
	for _, r := range rows {
		out = append(out, windowOf(store.GetTestingWindowRow(r)))
	}
	return out, nil
}

func windowOf(r store.GetTestingWindowRow) Window {
	return Window{
		ID: r.ID, StartsAt: r.StartsAt.UTC(), EndsAt: r.EndsAt.UTC(), Notes: r.Notes,
		Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

func getWindow(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, wid id.ID) (Window, error) {
	r, err := q.GetTestingWindow(ctx, store.GetTestingWindowParams{ID: wid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Window{}, ErrNotFound
	}
	if err != nil {
		return Window{}, fmt.Errorf("reading testing window: %w", err)
	}
	return windowOf(r), nil
}

func normalizeWindow(in WindowInput) (WindowInput, error) {
	var err error
	if in.StartsAt, err = instant(in.StartsAt, "starts_at"); err != nil {
		return in, err
	}
	if in.EndsAt, err = instant(in.EndsAt, "ends_at"); err != nil {
		return in, err
	}
	if !in.EndsAt.After(in.StartsAt) {
		return in, fieldErr("ends_at", ReasonOrder)
	}
	if in.EndsAt.Sub(in.StartsAt) > MaxWindow {
		return in, fieldErr("ends_at", ReasonTooLong)
	}
	var ok bool
	if in.Notes, ok = validate.Text(in.Notes, MaxWindowNotes); !ok {
		return in, fieldErr("notes", ReasonInvalid)
	}
	return in, nil
}

// windowDetails are the audit details of a window: its times (evidence of
// what was agreed when), never the notes.
func windowDetails(wid id.ID, v WindowInput) map[string]string {
	return map[string]string{
		"window_id": wid.String(), "starts_at": timeDetail(&v.StartsAt), "ends_at": timeDetail(&v.EndsAt),
	}
}

// CreateWindow adds a testing window to an engagement.
func (s *Service) CreateWindow(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in WindowInput) (Window, error) {
	v, err := normalizeWindow(in)
	if err != nil {
		return Window{}, err
	}
	wid, err := id.New()
	if err != nil {
		return Window{}, err
	}
	var out Window
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if n, err := q.CountTestingWindows(ctx, eid); err != nil {
			return fmt.Errorf("counting testing windows: %w", err)
		} else if n >= MaxWindows {
			return ErrTooMany
		}
		if err := q.CreateTestingWindow(ctx, store.CreateTestingWindowParams{
			ID: wid, EngagementID: eid, StartsAt: v.StartsAt, EndsAt: v.EndsAt, Notes: v.Notes,
		}); err != nil {
			return fmt.Errorf("creating testing window: %w", err)
		}
		record(a.Event(audit.ActionTestingWindowCreate, audit.OutcomeSuccess, eid, windowDetails(wid, v)))
		out, err = getWindow(ctx, q, sc, eid, wid)
		return err
	})
	return out, err
}

// UpdateWindow replaces a testing window last read at version.
func (s *Service) UpdateWindow(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, wid id.ID, version uint32,
	in WindowInput,
) (Window, error) {
	v, err := normalizeWindow(in)
	if err != nil {
		return Window{}, err
	}
	var out Window
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := q.LockTestingWindow(ctx, store.LockTestingWindowParams{ID: wid, EngagementID: eid})
		if err := lockRecord(err, before.Version, version, "testing window"); err != nil {
			return err
		}
		changed := changedFields(
			change{"starts_at", !v.StartsAt.Equal(before.StartsAt)},
			change{"ends_at", !v.EndsAt.Equal(before.EndsAt)},
			change{"notes", v.Notes != before.Notes},
		)
		if changed != "" {
			if err := q.UpdateTestingWindow(ctx, store.UpdateTestingWindowParams{
				StartsAt: v.StartsAt, EndsAt: v.EndsAt, Notes: v.Notes, ID: wid, EngagementID: eid,
			}); err != nil {
				return fmt.Errorf("updating testing window: %w", err)
			}
			d := windowDetails(wid, v)
			d["changed"] = changed
			record(a.Event(audit.ActionTestingWindowUpdate, audit.OutcomeSuccess, eid, d))
		}
		out, err = getWindow(ctx, q, sc, eid, wid)
		return err
	})
	return out, err
}

// DeleteWindow deletes a testing window last read at version.
func (s *Service) DeleteWindow(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, wid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := q.LockTestingWindow(ctx, store.LockTestingWindowParams{ID: wid, EngagementID: eid})
		if err := lockRecord(err, before.Version, version, "testing window"); err != nil {
			return err
		}
		if err := q.DeleteTestingWindow(ctx, store.DeleteTestingWindowParams{ID: wid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting testing window: %w", err)
		}
		record(a.Event(audit.ActionTestingWindowDelete, audit.OutcomeSuccess, eid,
			windowDetails(wid, WindowInput{StartsAt: before.StartsAt, EndsAt: before.EndsAt})))
		return nil
	})
}
