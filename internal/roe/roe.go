// Package roe manages the rules of engagement of an engagement: the client's authorizations to test (with optional documents),
// the agreed testing windows and the emergency contacts. They are what the
// lifecycle preconditions check before testing starts.
//
// Invariants enforced here, not in the callers:
//   - Every read and every change goes through the caller's query scope:
//     an engagement outside it does not exist (ErrNotFound).
//     Changes are open to everyone who sees the engagement (admins and its
//     team, like the scope).
//   - Changes lock the engagement first, which orders them with each other,
//     with document uploads and with the engagement's deletion.
//   - Times are UTC instants with second precision.
//   - Changes of a record require the version the caller last saw.
//   - Every change is audited in its transaction. Details hold
//     IDs, the authorization type, times and the names of changed fields;
//     never names, contact details or notes.
package roe

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// Limits per engagement (and of the list responses).
const (
	MaxAuthorizations = 100
	MaxWindows        = 500
	MaxContacts       = 50
)

// Field limits in characters (the API spec states the same).
const (
	MaxGrantedBy          = 200
	MaxAuthorizationNotes = 10000
	MaxWindowNotes        = 2000
	MaxContactName        = 200
	MaxContactRole        = 200
	MaxPhone              = 50
	MaxContactNotes       = 2000
	// MaxWindow is the longest testing window. Longer periods are
	// engagements, not windows, and are almost always a typo in the year.
	MaxWindow = 366 * 24 * time.Hour
	// grantSkew tolerates clocks and time zones when an authorization is
	// recorded right after it was granted.
	grantSkew = 24 * time.Hour
)

// Times outside [minTime, maxTime) are rejected as typos.
var (
	minTime = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	maxTime = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

// Field error reasons (stable, part of the API).
const (
	ReasonRequired    = "required"
	ReasonInvalid     = "invalid"
	ReasonUnknownType = "unknown_type"
	ReasonOutOfRange  = "out_of_range"
	ReasonOrder       = "end_before_start"
	ReasonTooLong     = "window_too_long"
	ReasonFuture      = "in_future"
	ReasonUnreachable = "phone_or_email"
)

var (
	// ErrNotFound means there is no such engagement or record within the
	// caller's scope.
	ErrNotFound = errors.New("not found")
	// ErrVersionMismatch means the record changed since the caller read it.
	ErrVersionMismatch = errors.New("the record was changed in the meantime")
	// ErrTooMany means the engagement has the maximum number of records of
	// this kind.
	ErrTooMany = errors.New("the engagement has too many records of this kind")
)

// FieldError rejects an input field.
type FieldError struct{ Field, Reason string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Reason }

func fieldErr(field, reason string) *FieldError { return &FieldError{Field: field, Reason: reason} }

// BlobRemover removes the stored blobs of files whose metadata a committed
// change deleted (attachments.Service).
type BlobRemover interface {
	RemoveBlobs(ctx context.Context, fids []id.ID, why string)
}

// Service manages the rules of engagement.
type Service struct {
	q     *store.Queries
	audit audit.Auditor
	blobs BlobRemover
	now   func() time.Time
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Blobs removes the documents of deleted authorizations right after the
	// commit. Nil leaves them to the orphan sweeper.
	Blobs BlobRemover
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time
}

// New returns a rules-of-engagement service.
func New(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, blobs: o.Blobs, now: now}
}

// checkEngagement requires the engagement within the scope (a list must
// tell an empty one from a foreign engagement).
func checkEngagement(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) error {
	_, err := q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading engagement: %w", err)
	}
	return nil
}

// lockEngagement locks an engagement within the scope (the engagement
// service's query).
// lockEngagement locks an engagement for a change of its content and
// refuses a closed or cancelled one (lifecycle.ErrFrozen).
func lockEngagement(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) error {
	e, err := q.LockEngagement(ctx, store.LockEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking engagement: %w", err)
	}
	if lifecycle.Frozen(lifecycle.State(e.State)) {
		return lifecycle.ErrFrozen
	}
	return nil
}

// lockRecord maps the result of a record lock and checks the version.
func lockRecord(err error, version, want uint32, what string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking %s: %w", what, err)
	}
	if version != want {
		return ErrVersionMismatch
	}
	return nil
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}

// instant normalizes a time to UTC with second precision and checks its
// range.
func instant(t time.Time, field string) (time.Time, error) {
	if t.IsZero() {
		return time.Time{}, fieldErr(field, ReasonRequired)
	}
	t = t.UTC().Truncate(time.Second)
	if t.Before(minTime) || !t.Before(maxTime) {
		return time.Time{}, fieldErr(field, ReasonOutOfRange)
	}
	return t, nil
}

// optionalInstant is instant for an optional time.
func optionalInstant(t *time.Time, field string) (*time.Time, error) {
	if t == nil {
		return nil, nil //nolint:nilnil // absent is valid
	}
	v, err := instant(*t, field)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *t, Valid: true}
}

func timePtr(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time.UTC()
	return &v
}

func sameTime(a *time.Time, b sql.NullTime) bool {
	if a == nil || !b.Valid {
		return a == nil && !b.Valid
	}
	return a.Equal(b.Time)
}

// timeDetail formats a time for audit details ("" when absent).
func timeDetail(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// changedFields names the fields whose diff is true, in order.
type change struct {
	name string
	diff bool
}

func changedFields(cs ...change) string {
	var out []string
	for _, c := range cs {
		if c.diff {
			out = append(out, c.name)
		}
	}
	return strings.Join(out, ",")
}
