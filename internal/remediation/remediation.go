// Package remediation implements the remediation status of findings: after a report version is published, the client reports fixes
// or accepts risks in the portal, and the team records the same, each
// change with an optional note in a history both sides see.
//
// Invariants enforced here, not in the callers:
//
//   - Only published findings take remediation changes: a finding that a
//     published, not withdrawn report version contains (report version
//     findings, written by the render job). The portal sees nothing else,
//     and sees a published finding only as the newest published version
//     shows it (reference, title, severity), never the live finding.
//
//   - The remediation is separate from the content: its own status and
//     version (ETag), no change of the finding's version, updated_at or
//     editors, and it is not locked by a final status.
//
//   - Changes are possible while the engagement is open: not after it was
//     closed or cancelled. The retest statuses (retest_pending, resolved,
//     not_resolved) are set by retest rounds only (package retest, through
//     Apply); while a finding is retest_pending, its status does
//     not change here.
//
//   - Every change is recorded in the history and audited in its
//     transaction, with IDs, status codes and a MAC of the note,
//     never the note itself.
//
// Authorization: the route policies decide who may call which function
// (internal users through the internal scope, portal users through the
// portal scope).
package remediation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Status is a remediation status.
type Status string

// The remediation statuses. The portal sets Open, FixReported and RiskAccepted;
// the retest sets the others.
const (
	StatusOpen          Status = "open"
	StatusFixReported   Status = "fix_reported"
	StatusRetestPending Status = "retest_pending"
	StatusResolved      Status = "resolved"
	StatusNotResolved   Status = "not_resolved"
	StatusRiskAccepted  Status = "risk_accepted"
)

// Statuses lists every status in workflow order.
var Statuses = []Status{StatusOpen, StatusFixReported, StatusRetestPending, StatusResolved, StatusNotResolved, StatusRiskAccepted}

// Surfaces of a change.
const (
	SurfaceInternal = string(store.FindingRemediationEventsSurfaceInternal)
	SurfacePortal   = string(store.FindingRemediationEventsSurfacePortal)
)

// Limits.
const (
	// MaxNote is the length of a note, in characters.
	MaxNote = 10000
	// MaxEvents bounds the history of a finding.
	MaxEvents = 200
	// MaxEngagementEvents bounds the histories of an engagement.
	MaxEngagementEvents = 10000
	// maxPublishedRows bounds the rows read for the portal's list: every
	// finding of every published version.
	maxPublishedRows = 20000
)

// NoteMACPurpose is the purpose of a note's MAC in the audit log
// (audit.Keyring.DetailMAC).
const NoteMACPurpose = "remediation.note"

// Reasons of an InputError.
const (
	ReasonRequired = "required"
	ReasonInvalid  = "invalid"
	ReasonTooLong  = "too_long"
	// ReasonNotAllowed: a status this surface does not set (the retest
	// statuses, or open from the portal).
	ReasonNotAllowed = "not_allowed"
)

var (
	// ErrNotFound means there is no such engagement or finding within the
	// caller's scope; on the portal also a finding that is not published.
	ErrNotFound = errors.New("remediation: not found")
	// ErrVersionMismatch means the remediation changed since the caller read
	// it.
	ErrVersionMismatch = errors.New("remediation: changed in the meantime")
	// ErrNotPublished means no published report version contains the
	// finding.
	ErrNotPublished = errors.New("remediation: the finding is not published")
	// ErrEngagementState means the engagement is closed or cancelled.
	ErrEngagementState = errors.New("remediation: the engagement is closed")
	// ErrTooManyEvents means the finding or the engagement has the most
	// history entries allowed.
	ErrTooManyEvents = errors.New("remediation: too many history entries")
	// ErrRetestPending means the finding is in a retest round in progress:
	// its status changes with the round.
	ErrRetestPending = errors.New("remediation: the finding is being retested")
)

// InputError reports an invalid field of a request.
type InputError struct{ Field, Reason string }

func (e *InputError) Error() string { return e.Field + ": " + e.Reason }

// Writable reports whether remediation changes are possible while the
// engagement is in state st.
func Writable(st lifecycle.State) bool {
	switch st {
	case lifecycle.Closed, lifecycle.Cancelled, lifecycle.Purged, lifecycle.Draft:
		return false
	default:
		return true
	}
}

// Settable returns the statuses a surface may set.
func Settable(surface string) []Status {
	if surface == SurfacePortal {
		return []Status{StatusFixReported, StatusRiskAccepted}
	}
	return []Status{StatusOpen, StatusFixReported, StatusRiskAccepted}
}

// Input is a remediation change: the new status and a note. A note is
// required to accept a risk and to add to the history without changing the
// status.
type Input struct {
	Status string
	Note   string
}

// clean validates an input for a change from the current status.
func clean(in Input, surface string, from Status) (Status, string, error) {
	to := Status(in.Status)
	if !slices.Contains(Statuses, to) {
		return "", "", &InputError{Field: "status", Reason: ReasonInvalid}
	}
	if !slices.Contains(Settable(surface), to) {
		return "", "", &InputError{Field: "status", Reason: ReasonNotAllowed}
	}
	note, ok := validate.Text(in.Note, MaxNote)
	switch {
	case !ok && utf8.ValidString(in.Note) && utf8.RuneCountInString(in.Note) > MaxNote:
		return "", "", &InputError{Field: "note", Reason: ReasonTooLong}
	case !ok:
		return "", "", &InputError{Field: "note", Reason: ReasonInvalid}
	case strings.TrimSpace(note) == "" && (to == StatusRiskAccepted || to == from):
		return "", "", &InputError{Field: "note", Reason: ReasonRequired}
	}
	return to, note, nil
}

// Event is an entry of a finding's remediation history.
type Event struct {
	ID       id.ID
	From, To Status
	Note     string
	Surface  string
	// ActorName is empty on the portal for a change by the team.
	ActorName string
	// ActorID is set on internal reads only.
	ActorID   id.ID
	CreatedAt time.Time
}

// Remediation is a finding's remediation as the team sees it.
type Remediation struct {
	FindingID id.ID
	Status    Status
	Version   uint32
	// Published: a published report version contains the finding.
	Published bool
	// Writable: a change is possible now (published, engagement open).
	Writable bool
	Events   []Event
}

// PortalFinding is a published finding as the portal shows it: the newest
// published report version's snapshot and the remediation.
type PortalFinding struct {
	ID           id.ID
	Ref          int
	Title        string
	Severity     string
	ReportNumber int
	Status       Status
	Version      uint32
	// Writable: the client may change the remediation now.
	Writable bool
	// Events is set for a single finding only.
	Events []Event
}

// Options configure a Service.
type Options struct {
	DB    *sql.DB
	Audit *audit.Log
	// Keys make the MAC of a note in the audit log; nil leaves it out.
	Keys *audit.Keyring
	Now  func() time.Time
}

// Service manages remediation.
type Service struct {
	q     *store.Queries
	audit *audit.Log
	keys  *audit.Keyring
	now   func() time.Time
}

// New returns a Service.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, keys: o.Keys, now: o.Now}
}

// Get returns the remediation of a finding within the scope, with its
// history.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, eid, fid id.ID) (Remediation, error) {
	return get(ctx, s.q, sc, eid, fid)
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, fid id.ID) (Remediation, error) {
	r, err := q.GetFindingRemediation(ctx, store.GetFindingRemediationParams{
		ID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Remediation{}, ErrNotFound
	}
	if err != nil {
		return Remediation{}, fmt.Errorf("reading remediation: %w", err)
	}
	rows, err := q.ListRemediationEvents(ctx, store.ListRemediationEventsParams{
		FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxEvents,
	})
	if err != nil {
		return Remediation{}, fmt.Errorf("listing remediation history: %w", err)
	}
	out := Remediation{
		FindingID: r.ID, Status: Status(r.RemediationStatus), Version: r.RemediationVersion, Published: r.Published,
		Writable: r.Published && Writable(lifecycle.State(r.EngagementState)) && Status(r.RemediationStatus) != StatusRetestPending,
		Events:   make([]Event, 0, len(rows)),
	}
	for _, e := range rows {
		out.Events = append(out.Events, Event{
			ID: e.ID, From: Status(e.FromStatus), To: Status(e.ToStatus), Note: e.Note, Surface: string(e.Surface),
			ActorName: e.ActorName, ActorID: e.ActorID, CreatedAt: e.CreatedAt.UTC(),
		})
	}
	return out, nil
}

// Change changes the remediation of a finding within the scope, last read
// at version.
func (s *Service) Change(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, version uint32, in Input) (Remediation, error) {
	var out Remediation
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		e, err := q.LockEngagementForChange(ctx, store.LockEngagementForChangeParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking engagement: %w", err)
		}
		st := lifecycle.State(e.State)
		if st == lifecycle.Purged {
			return ErrNotFound
		}
		if err := s.change(ctx, q, record, a, eid, fid, st, version, in, SurfaceInternal); err != nil {
			return err
		}
		out, err = get(ctx, q, sc, eid, fid)
		return err
	})
	return out, err
}

// change applies a change to a finding of a locked engagement in state st.
// The order of the checks is part of the contract: a missing finding is not
// found, a stale version fails before anything about the content is said,
// then the publication, the engagement's state and the input.
func (s *Service) change(ctx context.Context, q *store.Queries, record func(audit.Event), a audit.Actor,
	eid, fid id.ID, st lifecycle.State, version uint32, in Input, surface string,
) error {
	cur, err := q.LockFindingRemediation(ctx, store.LockFindingRemediationParams{ID: fid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking finding: %w", err)
	}
	if !cur.Published && surface == SurfacePortal {
		return ErrNotFound
	}
	if cur.RemediationVersion != version {
		return ErrVersionMismatch
	}
	if !cur.Published {
		return ErrNotPublished
	}
	if !Writable(st) {
		return ErrEngagementState
	}
	from := Status(cur.RemediationStatus)
	if from == StatusRetestPending {
		return ErrRetestPending
	}
	to, note, err := clean(in, surface, from)
	if err != nil {
		return err
	}
	n, err := q.CountRemediationEvents(ctx, store.CountRemediationEventsParams{FindingID: fid, EngagementID: eid})
	if err != nil {
		return fmt.Errorf("counting remediation history: %w", err)
	}
	total, err := q.CountEngagementRemediationEvents(ctx, eid)
	if err != nil {
		return fmt.Errorf("counting remediation history: %w", err)
	}
	if n >= MaxEvents || total >= MaxEngagementEvents {
		return ErrTooManyEvents
	}
	evid, err := Apply(ctx, q, a, eid, fid, from, to, note, surface, s.now().UTC())
	if err != nil {
		return err
	}
	details := map[string]string{
		"finding_id": fid.String(), "event_id": evid.String(), "from": string(from), "to": string(to), "surface": surface,
	}
	if note != "" && s.keys != nil {
		details["note_key_id"], details["note_mac"] = s.keys.DetailMAC(NoteMACPurpose, []byte(note))
	}
	record(a.Event(audit.ActionFindingRemediation, audit.OutcomeSuccess, eid, details))
	return nil
}

// Apply sets the remediation status of finding fid, locked in q's
// transaction with its engagement, from from to to and records the change
// in the history. It returns the history event's ID. The caller audits it.
// The retest applies its statuses through it without the
// history limits: a round adds at most two entries per finding, and the
// rounds of an engagement are bounded.
func Apply(ctx context.Context, q *store.Queries, a audit.Actor, eid, fid id.ID, from, to Status, note, surface string,
	at time.Time,
) (id.ID, error) {
	evid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	if err := q.SetFindingRemediation(ctx, store.SetFindingRemediationParams{RemediationStatus: string(to), ID: fid, EngagementID: eid}); err != nil {
		return id.ID{}, fmt.Errorf("changing remediation: %w", err)
	}
	if err := q.CreateRemediationEvent(ctx, store.CreateRemediationEventParams{
		ID: evid, EngagementID: eid, FindingID: fid, FromStatus: string(from), ToStatus: string(to), Note: note,
		ActorID: a.UserID, Surface: store.FindingRemediationEventsSurface(surface), CreatedAt: at,
	}); err != nil {
		return id.ID{}, fmt.Errorf("recording remediation history: %w", err)
	}
	return evid, nil
}

// PortalList returns the published findings of an engagement of the portal
// user's client: per finding the newest published version's snapshot, in
// that version's order, then findings only older versions contain.
func (s *Service) PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]PortalFinding, error) {
	cid := id.NullID{ID: sc.ClientID(), Valid: true}
	eng, err := s.q.PortalGetEngagement(ctx, store.PortalGetEngagementParams{ID: eid, PortalClientID: cid})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := s.q.PortalListPublishedFindings(ctx, store.PortalListPublishedFindingsParams{
		EngagementID: eid, PortalClientID: cid, Limit: maxPublishedRows,
	})
	if err != nil {
		return nil, fmt.Errorf("listing published findings: %w", err)
	}
	writable := Writable(lifecycle.State(eng.State))
	seen := map[id.ID]bool{}
	out := []PortalFinding{}
	for _, r := range rows {
		if seen[r.FindingID] {
			continue
		}
		seen[r.FindingID] = true
		out = append(out, PortalFinding{
			ID: r.FindingID, Ref: int(r.Ref), Title: r.Title, Severity: r.Severity, ReportNumber: int(r.ReportNumber),
			Status: Status(r.RemediationStatus), Version: r.RemediationVersion,
			Writable: writable && Status(r.RemediationStatus) != StatusRetestPending,
		})
	}
	return out, nil
}

// PortalGet returns a published finding of an engagement of the portal
// user's client with its history. A finding that is not published is not
// found.
func (s *Service) PortalGet(ctx context.Context, sc policy.PortalScope, eid, fid id.ID) (PortalFinding, error) {
	return portalGet(ctx, s.q, sc, eid, fid)
}

func portalGet(ctx context.Context, q *store.Queries, sc policy.PortalScope, eid, fid id.ID) (PortalFinding, error) {
	cid := id.NullID{ID: sc.ClientID(), Valid: true}
	r, err := q.PortalGetPublishedFinding(ctx, store.PortalGetPublishedFindingParams{FindingID: fid, EngagementID: eid, PortalClientID: cid})
	if errors.Is(err, sql.ErrNoRows) {
		return PortalFinding{}, ErrNotFound
	}
	if err != nil {
		return PortalFinding{}, fmt.Errorf("reading published finding: %w", err)
	}
	rows, err := q.PortalListRemediationEvents(ctx, store.PortalListRemediationEventsParams{
		FindingID: fid, EngagementID: eid, PortalClientID: cid, Limit: MaxEvents,
	})
	if err != nil {
		return PortalFinding{}, fmt.Errorf("listing remediation history: %w", err)
	}
	out := PortalFinding{
		ID: r.FindingID, Ref: int(r.Ref), Title: r.Title, Severity: r.Severity, ReportNumber: int(r.ReportNumber),
		Status: Status(r.RemediationStatus), Version: r.RemediationVersion,
		Writable: Writable(lifecycle.State(r.EngagementState)) && Status(r.RemediationStatus) != StatusRetestPending,
		Events:   make([]Event, 0, len(rows)),
	}
	for _, e := range rows {
		ev := Event{
			ID: e.ID, From: Status(e.FromStatus), To: Status(e.ToStatus), Note: e.Note, Surface: string(e.Surface),
			CreatedAt: e.CreatedAt.UTC(),
		}
		// The client's own people by name; the team as the team.
		if ev.Surface == SurfacePortal {
			ev.ActorName = e.ActorName
		}
		out.Events = append(out.Events, ev)
	}
	return out, nil
}

// PortalChange changes the remediation of a published finding of an
// engagement of the portal user's client, last read at version.
func (s *Service) PortalChange(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, fid id.ID, version uint32, in Input) (PortalFinding, error) {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		e, err := q.PortalLockEngagement(ctx, store.PortalLockEngagementParams{ID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true}})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking engagement: %w", err)
		}
		return s.change(ctx, q, record, a, eid, fid, lifecycle.State(e.State), version, in, SurfacePortal)
	})
	if err != nil {
		return PortalFinding{}, err
	}
	return portalGet(ctx, s.q, sc, eid, fid)
}

func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}
