// Package retest implements retest rounds: after a report
// version is published, the client asks in the portal, or the team decides,
// to retest a set of published findings; the team starts the round, records
// a result for each finding with a Markdown note and evidence, and completes
// it.
//
// Invariants enforced here, not in the callers:
//
//   - A round covers published findings only (a published, not withdrawn
//     report version contains them), at most MaxFindings, and an engagement
//     has at most one round that is requested or in progress, and at most
//     MaxRetests rounds in all.
//
//   - Starting a round is the move into retest: from remediation it is the
//     engagement's transition with its preconditions (the authorization,
//     the testing window and the emergency contact), acknowledged
//     like any transition; in retest the same warnings are raised again.
//     Its findings become retest_pending and the remediation history
//     records it; the client cannot change them until the round ends.
//
//   - Completing a round needs a result for every finding. It applies the
//     results (resolved, not_resolved, or for not_tested the status before
//     the round) and moves the engagement back to remediation, in one
//     transaction. Cancelling a round in progress restores the statuses
//     before the round and moves back the same way. While a round is in
//     progress the engagement does not leave retest otherwise
//     (lifecycle.ErrRetestInProgress).
//
//   - The portal sees the rounds of its client's engagements, the findings
//     of a round as the newest published version shows them, and the
//     results of completed rounds only.
//
//   - Every change is audited in its transaction with IDs, codes
//     and MACs of notes and reasons, never their text, and
//     recorded in the engagement's timeline.
//
// Authorization: the route policies decide who may call which function
// (internal users through the internal scope, portal users through the
// portal scope).
package retest

import (
	"context"
	"database/sql"
	"encoding/json"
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
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/remediation"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// State is the state of a round.
type State string

// The states of a round. Requested and in progress are open; the others
// are final.
const (
	StateRequested  State = "requested"
	StateInProgress State = "in_progress"
	StateCompleted  State = "completed"
	StateDeclined   State = "declined"
	StateCancelled  State = "cancelled"
)

// Result is the result of retesting a finding.
type Result string

// The results.
const (
	ResultResolved    Result = "resolved"
	ResultNotResolved Result = "not_resolved"
	ResultNotTested   Result = "not_tested"
)

// Results lists the results.
var Results = []Result{ResultResolved, ResultNotResolved, ResultNotTested}

// Surfaces of a request.
const (
	SurfaceInternal = string(store.RetestsRequestedViaInternal)
	SurfacePortal   = string(store.RetestsRequestedViaPortal)
)

// Limits.
const (
	// MaxFindings bounds the findings of a round.
	MaxFindings = 200
	// MaxRetests bounds the rounds of an engagement.
	MaxRetests = 50
	// MaxNote is the length of a request's plain-text note, in characters.
	MaxNote = 2000
	// MaxResultNote is the length of a result's Markdown note.
	MaxResultNote = 10000
	// maxPortalRows bounds the rows read for the portal's list.
	maxPortalRows = MaxRetests * MaxFindings
	// maxPublished bounds the published findings listed (findings.MaxFindings).
	maxPublished = 2000
)

// MAC purposes in the audit log (audit.Keyring.DetailMAC).
const (
	NoteMACPurpose       = "retest.note"
	ResultNoteMACPurpose = "retest.result_note"
)

// Reasons of an InputError.
const (
	ReasonRequired = "required"
	ReasonInvalid  = "invalid"
	ReasonTooLong  = "too_long"
	ReasonTooMany  = "too_many"
	// ReasonNotPublished: a finding that no published report version
	// contains.
	ReasonNotPublished = "not_published"
	// ReasonUnknownEvidence: the note references evidence the result does
	// not have.
	ReasonUnknownEvidence = "unknown_evidence"
)

var (
	// ErrNotFound means there is no such engagement, round or finding of a
	// round within the caller's scope.
	ErrNotFound = errors.New("retest: not found")
	// ErrVersionMismatch means the round or result changed since the caller
	// read it.
	ErrVersionMismatch = errors.New("retest: changed in the meantime")
	// ErrRetestOpen means the engagement already has a round that is
	// requested or in progress.
	ErrRetestOpen = errors.New("retest: a round is already open")
	// ErrTooManyRetests means the engagement has MaxRetests rounds.
	ErrTooManyRetests = errors.New("retest: too many rounds")
	// ErrState means the round's state does not allow the operation.
	ErrState = errors.New("retest: not possible in the round's state")
	// ErrEngagementState means the engagement's state does not allow the
	// operation: a request needs a delivered engagement that is not closed,
	// a start remediation or retest.
	ErrEngagementState = errors.New("retest: not possible in the engagement's state")
	// ErrResultsMissing means a round is completed before every finding
	// has a result.
	ErrResultsMissing = errors.New("retest: results are missing")
	// ErrNotPublished means a finding of the round is no longer published
	// when the round starts.
	ErrNotPublished = errors.New("retest: a finding is no longer published")
)

// InputError reports an invalid field of a request.
type InputError struct{ Field, Reason string }

func (e *InputError) Error() string { return e.Field + ": " + e.Reason }

// Ref names a user.
type Ref struct {
	ID   id.ID
	Name string
}

// Retest is a round as the team sees it.
type Retest struct {
	ID           id.ID
	Number       int
	State        State
	Note         string
	RequestedBy  Ref
	RequestedVia string
	RequestedAt  time.Time
	StartedBy    *Ref
	StartedAt    *time.Time
	ClosedBy     *Ref
	ClosedAt     *time.Time
	CloseReason  string
	Version      uint32
	FindingCount int
	ResultCount  int
	// Findings is set for a single round only.
	Findings []Finding
}

// Finding is a finding of a round with its result.
type Finding struct {
	ID       id.ID
	Ref      int
	Title    string
	Severity string
	// RemediationStatus is the finding's current status.
	RemediationStatus remediation.Status
	// PrevStatus is the status before the round started (empty before).
	PrevStatus remediation.Status
	Result     Result
	Note       string
	Doc        markdown.Node
	TestedBy   *Ref
	TestedAt   *time.Time
	Evidence   int
	Version    uint32
}

// Input is a request: the findings and a plain-text note.
type Input struct {
	FindingIDs []id.ID
	Note       string
}

// StartInput acknowledges the warnings of a start with a reason.
type StartInput struct {
	Acknowledge []string
	Reason      string
}

// ResultInput is the result of a finding with its Markdown note.
type ResultInput struct {
	Result string
	Note   string
}

// Options configure a Service.
type Options struct {
	DB    *sql.DB
	Audit *audit.Log
	// Keys make the MACs of notes and reasons; nil leaves them out.
	Keys *audit.Keyring
	Now  func() time.Time
}

// Service manages retest rounds.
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

func refOf(uid id.NullID, name sql.NullString) *Ref {
	if !uid.Valid {
		return nil
	}
	return &Ref{ID: uid.ID, Name: name.String}
}

func timeOf(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	u := t.Time.UTC()
	return &u
}

// List returns the rounds of an engagement within the scope, newest first.
func (s *Service) List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Retest, error) {
	if _, err := s.q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID}); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := s.q.ListRetests(ctx, store.ListRetestsParams{EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxRetests})
	if err != nil {
		return nil, fmt.Errorf("listing retests: %w", err)
	}
	out := make([]Retest, 0, len(rows))
	for _, r := range rows {
		out = append(out, Retest{
			ID: r.ID, Number: int(r.Number), State: State(r.State), Note: r.Note,
			RequestedBy: Ref{ID: r.RequestedBy, Name: r.RequestedByName}, RequestedVia: string(r.RequestedVia),
			RequestedAt: r.RequestedAt.UTC(), StartedBy: refOf(r.StartedBy, r.StartedByName), StartedAt: timeOf(r.StartedAt),
			ClosedBy: refOf(r.ClosedBy, r.ClosedByName), ClosedAt: timeOf(r.ClosedAt), CloseReason: r.CloseReason,
			Version: r.Version, FindingCount: int(r.FindingCount), ResultCount: int(r.ResultCount),
		})
	}
	return out, nil
}

// Published is a finding a published report version contains.
type Published struct {
	ID                id.ID
	Ref               int
	Title             string
	Severity          string
	RemediationStatus remediation.Status
}

// Published returns the findings of an engagement within the scope that a
// published report version contains: those a round may cover.
func (s *Service) Published(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Published, error) {
	rows, err := s.q.ListPublishedFindings(ctx, store.ListPublishedFindingsParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: maxPublished,
	})
	if err != nil {
		return nil, fmt.Errorf("listing published findings: %w", err)
	}
	out := make([]Published, 0, len(rows))
	for _, r := range rows {
		out = append(out, Published{
			ID: r.ID, Ref: int(r.Ref), Title: r.Title, Severity: r.Severity,
			RemediationStatus: remediation.Status(r.RemediationStatus),
		})
	}
	return out, nil
}

// Get returns a round of an engagement within the scope with its findings.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, eid, rid id.ID) (Retest, error) {
	return get(ctx, s.q, sc, eid, rid)
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, rid id.ID) (Retest, error) {
	r, err := q.GetRetest(ctx, store.GetRetestParams{ID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Retest{}, ErrNotFound
	}
	if err != nil {
		return Retest{}, fmt.Errorf("reading retest: %w", err)
	}
	rows, err := q.ListRetestFindings(ctx, store.ListRetestFindingsParams{RetestID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return Retest{}, fmt.Errorf("listing retest findings: %w", err)
	}
	out := Retest{
		ID: r.ID, Number: int(r.Number), State: State(r.State), Note: r.Note,
		RequestedBy: Ref{ID: r.RequestedBy, Name: r.RequestedByName}, RequestedVia: string(r.RequestedVia),
		RequestedAt: r.RequestedAt.UTC(), StartedBy: refOf(r.StartedBy, r.StartedByName), StartedAt: timeOf(r.StartedAt),
		ClosedBy: refOf(r.ClosedBy, r.ClosedByName), ClosedAt: timeOf(r.ClosedAt), CloseReason: r.CloseReason,
		Version: r.Version, FindingCount: int(r.FindingCount), ResultCount: int(r.ResultCount),
		Findings: make([]Finding, 0, len(rows)),
	}
	for _, f := range rows {
		fi := Finding{
			ID: f.FindingID, Ref: int(f.Ref), Title: f.Title, Severity: f.Severity,
			RemediationStatus: remediation.Status(f.RemediationStatus), PrevStatus: remediation.Status(f.PrevStatus.String),
			Result: Result(f.Result.String), Note: f.Note, TestedBy: refOf(f.TestedBy, f.TestedByName), TestedAt: timeOf(f.TestedAt),
			Evidence: int(f.EvidenceCount), Version: f.Version,
		}
		if f.Note != "" {
			if f.DocVersion != markdown.Version || json.Unmarshal(f.Doc, &fi.Doc) != nil {
				if fi.Doc, err = markdown.ParseFor(ctx, sc.UserID.String(), f.Note); err != nil {
					return Retest{}, err
				}
			}
		}
		out.Findings = append(out.Findings, fi)
	}
	return out, nil
}

// cleanInput validates a request: one to MaxFindings distinct findings and
// a note of at most MaxNote characters.
func cleanInput(in Input) ([]id.ID, string, error) {
	ids := slices.Clone(in.FindingIDs)
	slices.SortFunc(ids, func(a, b id.ID) int { return strings.Compare(a.String(), b.String()) })
	ids = slices.Compact(ids)
	switch {
	case len(ids) == 0:
		return nil, "", &InputError{Field: "finding_ids", Reason: ReasonRequired}
	case len(ids) > MaxFindings:
		return nil, "", &InputError{Field: "finding_ids", Reason: ReasonTooMany}
	}
	note, err := cleanText("note", in.Note, MaxNote, false)
	if err != nil {
		return nil, "", err
	}
	return ids, note, nil
}

// cleanText validates plain text of at most limit characters.
func cleanText(field, s string, limit int, required bool) (string, error) {
	t, ok := validate.Text(s, limit)
	switch {
	case !ok && utf8.ValidString(s) && utf8.RuneCountInString(strings.TrimSpace(s)) > limit:
		return "", &InputError{Field: field, Reason: ReasonTooLong}
	case !ok:
		return "", &InputError{Field: field, Reason: ReasonInvalid}
	case required && strings.TrimSpace(t) == "":
		return "", &InputError{Field: field, Reason: ReasonRequired}
	}
	return t, nil
}

// requestable reports whether a round may be requested while the
// engagement is in st: after delivery, until it is closed.
func requestable(st lifecycle.State) bool {
	return st == lifecycle.Delivered || st == lifecycle.Remediation || st == lifecycle.Retest
}

// create records a requested round of a locked engagement in state st.
func (s *Service) create(ctx context.Context, q *store.Queries, record func(audit.Event), a audit.Actor, eid id.ID,
	st lifecycle.State, in Input, surface string,
) (id.ID, error) {
	ids, note, err := cleanInput(in)
	if err != nil {
		return id.ID{}, err
	}
	if !requestable(st) {
		return id.ID{}, ErrEngagementState
	}
	if err := checkRoom(ctx, q, eid); err != nil {
		return id.ID{}, err
	}
	if err := checkPublished(ctx, q, eid, ids); err != nil {
		return id.ID{}, err
	}
	if err := q.NextRetestNumber(ctx, eid); err != nil {
		return id.ID{}, fmt.Errorf("numbering retest: %w", err)
	}
	number, err := q.GetLastRetestNumber(ctx, eid)
	if err != nil {
		return id.ID{}, fmt.Errorf("reading retest number: %w", err)
	}
	rid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	at := s.now().UTC()
	if err := q.CreateRetest(ctx, store.CreateRetestParams{
		ID: rid, EngagementID: eid, Number: number, Note: note, RequestedBy: a.UserID,
		RequestedVia: store.RetestsRequestedVia(surface), RequestedAt: at,
	}); err != nil {
		return id.ID{}, fmt.Errorf("creating retest: %w", err)
	}
	if err := addFindings(ctx, q, eid, rid, ids); err != nil {
		return id.ID{}, err
	}
	tid, err := timeline(ctx, q, a, eid, rid, lifecycle.KindRetestRequested, nil, "", at)
	if err != nil {
		return id.ID{}, err
	}
	details := map[string]string{
		"retest_id": rid.String(), "number": fmt.Sprint(number), "findings": fmt.Sprint(len(ids)), "surface": surface,
		"timeline_event_id": tid.String(),
	}
	s.mac(details, "note", NoteMACPurpose, note)
	record(a.Event(audit.ActionRetestCreate, audit.OutcomeSuccess, eid, details))
	return rid, nil
}

// checkRoom fails when the engagement has an open round or MaxRetests
// rounds.
func checkRoom(ctx context.Context, q *store.Queries, eid id.ID) error {
	open, err := q.CountOpenRetests(ctx, eid)
	if err != nil {
		return fmt.Errorf("counting open retests: %w", err)
	}
	if open > 0 {
		return ErrRetestOpen
	}
	n, err := q.CountRetests(ctx, eid)
	if err != nil {
		return fmt.Errorf("counting retests: %w", err)
	}
	if n >= MaxRetests {
		return ErrTooManyRetests
	}
	return nil
}

// checkPublished locks the findings and fails unless each is published.
// A finding of another engagement or none at all is not published either.
func checkPublished(ctx context.Context, q *store.Queries, eid id.ID, ids []id.ID) error {
	for _, fid := range ids {
		f, err := q.LockFindingRemediation(ctx, store.LockFindingRemediationParams{ID: fid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !f.Published) {
			return &InputError{Field: "finding_ids", Reason: ReasonNotPublished}
		}
		if err != nil {
			return fmt.Errorf("locking finding: %w", err)
		}
	}
	return nil
}

func addFindings(ctx context.Context, q *store.Queries, eid, rid id.ID, ids []id.ID) error {
	for _, fid := range ids {
		if err := q.AddRetestFinding(ctx, store.AddRetestFindingParams{RetestID: rid, FindingID: fid, EngagementID: eid}); err != nil {
			return fmt.Errorf("adding retest finding: %w", err)
		}
	}
	return nil
}

// timeline records a retest event in the engagement's timeline.
func timeline(ctx context.Context, q *store.Queries, a audit.Actor, eid, rid id.ID, kind string, warnings []string, reason string,
	at time.Time,
) (id.ID, error) {
	tid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	if err := q.CreateTimelineEvent(ctx, store.CreateTimelineEventParams{
		ID: tid, EngagementID: eid, Kind: kind, RetestID: id.NullID{ID: rid, Valid: true},
		Warnings: strings.Join(warnings, ","), Reason: reason, ActorID: a.UserID, CreatedAt: at,
	}); err != nil {
		return id.ID{}, fmt.Errorf("recording timeline event: %w", err)
	}
	return tid, nil
}

// mac adds the MAC of a non-empty text to audit details as <name>_key_id
// and <name>_mac.
func (s *Service) mac(details map[string]string, name, purpose, text string) {
	if text != "" && s.keys != nil {
		details[name+"_key_id"], details[name+"_mac"] = s.keys.DetailMAC(purpose, []byte(text))
	}
}

// lockEngagement locks an engagement within the scope for a change and
// refuses a tombstone and a closed or cancelled engagement
// (lifecycle.ErrFrozen).
func lockEngagement(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (lifecycle.State, error) {
	e, err := q.LockEngagementForChange(ctx, store.LockEngagementForChangeParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("locking engagement: %w", err)
	}
	st := lifecycle.State(e.State)
	switch {
	case st == lifecycle.Purged:
		return "", ErrNotFound
	case lifecycle.Frozen(st):
		return "", lifecycle.ErrFrozen
	}
	return st, nil
}

// lockRetest locks a round of a locked engagement last read at version.
func lockRetest(ctx context.Context, q *store.Queries, eid, rid id.ID, version uint32) (store.LockRetestRow, error) {
	r, err := q.LockRetest(ctx, store.LockRetestParams{ID: rid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("locking retest: %w", err)
	}
	if r.Version != version {
		return r, ErrVersionMismatch
	}
	return r, nil
}

// Create records a round requested by the team.
func (s *Service) Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in Input) (Retest, error) {
	var out Retest
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := lockEngagement(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		rid, err := s.create(ctx, q, record, a, eid, st, in, SurfaceInternal)
		if err != nil {
			return err
		}
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	return out, err
}

// Update changes the findings and the note of a requested round last read
// at version.
func (s *Service) Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, in Input) (Retest, error) {
	ids, note, err := cleanInput(in)
	if err != nil {
		return Retest{}, err
	}
	var out Retest
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		r, err := lockRetest(ctx, q, eid, rid, version)
		if err != nil {
			return err
		}
		if State(r.State) != StateRequested {
			return ErrState
		}
		if err := checkPublished(ctx, q, eid, ids); err != nil {
			return err
		}
		if err := q.DeleteRetestFindings(ctx, store.DeleteRetestFindingsParams{RetestID: rid, EngagementID: eid}); err != nil {
			return fmt.Errorf("replacing retest findings: %w", err)
		}
		if err := addFindings(ctx, q, eid, rid, ids); err != nil {
			return err
		}
		if err := q.UpdateRetestRequest(ctx, store.UpdateRetestRequestParams{Note: note, ID: rid, EngagementID: eid}); err != nil {
			return fmt.Errorf("updating retest: %w", err)
		}
		details := map[string]string{"retest_id": rid.String(), "number": fmt.Sprint(r.Number), "findings": fmt.Sprint(len(ids))}
		s.mac(details, "note", NoteMACPurpose, note)
		record(a.Event(audit.ActionRetestUpdate, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	return out, err
}

// Start starts a requested round last read at version. From delivered it
// moves the engagement into remediation first (the client asked before the
// team moved on); from remediation it moves it into retest; in retest it
// stays. Either way the warnings of a move into retest must be
// acknowledged exactly, with a reason (a *lifecycle.WarningsError or
// *lifecycle.FieldError otherwise). The findings become retest_pending.
func (s *Service) Start(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, in StartInput) (Retest, error) {
	reason, err := lifecycle.CleanReason(in.Reason)
	if err != nil {
		return Retest{}, err
	}
	var out Retest
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := lockEngagement(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		r, err := lockRetest(ctx, q, eid, rid, version)
		if err != nil {
			return err
		}
		if State(r.State) != StateRequested {
			return ErrState
		}
		if st != lifecycle.Delivered && st != lifecycle.Remediation && st != lifecycle.Retest {
			return ErrEngagementState
		}
		at := s.now().UTC()
		raised, err := lifecycle.Preconditions(ctx, q, eid, lifecycle.Retest, at)
		if err != nil {
			return err
		}
		if err := lifecycle.CheckAcknowledged(raised, in.Acknowledge, reason); err != nil {
			return err
		}
		findings, err := q.LockRetestFindings(ctx, store.LockRetestFindingsParams{RetestID: rid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("locking retest findings: %w", err)
		}
		for _, f := range findings {
			if !f.Published {
				return ErrNotPublished
			}
		}
		details := map[string]string{"retest_id": rid.String(), "number": fmt.Sprint(r.Number), "findings": fmt.Sprint(len(findings))}
		// The acknowledged warnings go with the transition when there is
		// one, with the start otherwise.
		evWarnings, evReason := raised, reason
		if st == lifecycle.Delivered {
			// A move into remediation raises no warnings.
			tid, err := lifecycle.Move(ctx, q, s.keys, record, a, eid, st, lifecycle.Remediation, nil, "", at)
			if err != nil {
				return err
			}
			details["remediation_transition_event_id"] = tid.String()
			st = lifecycle.Remediation
		}
		if st == lifecycle.Remediation {
			tid, err := lifecycle.Move(ctx, q, s.keys, record, a, eid, st, lifecycle.Retest, raised, reason, at)
			if err != nil {
				return err
			}
			details["transition_event_id"] = tid.String()
			evWarnings, evReason = nil, ""
		}
		if err := q.StartRetest(ctx, store.StartRetestParams{
			StartedBy: id.NullID{ID: a.UserID, Valid: true}, StartedAt: sql.NullTime{Time: at, Valid: true}, ID: rid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("starting retest: %w", err)
		}
		for _, f := range findings {
			from := remediation.Status(f.RemediationStatus)
			if err := q.SetRetestPrevStatus(ctx, store.SetRetestPrevStatusParams{
				PrevStatus: sql.NullString{String: string(from), Valid: true}, RetestID: rid, FindingID: f.FindingID, EngagementID: eid,
			}); err != nil {
				return fmt.Errorf("recording previous status: %w", err)
			}
			if _, err := remediation.Apply(ctx, q, a, eid, f.FindingID, from, remediation.StatusRetestPending, "",
				remediation.SurfaceInternal, at); err != nil {
				return err
			}
		}
		tid, err := timeline(ctx, q, a, eid, rid, lifecycle.KindRetestStarted, evWarnings, evReason, at)
		if err != nil {
			return err
		}
		details["warnings"], details["timeline_event_id"] = strings.Join(raised, ","), tid.String()
		if st == lifecycle.Retest {
			s.mac(details, "reason", lifecycle.ReasonMACPurpose, reason)
		}
		record(a.Event(audit.ActionRetestStart, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	return out, err
}

// Decline declines a requested round last read at version with a reason
// the client sees.
func (s *Service) Decline(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, reason string) (Retest, error) {
	return s.close(ctx, sc, a, eid, rid, version, reason, StateDeclined)
}

// Cancel cancels a round in progress last read at version with a reason the
// client sees: the findings get their status before the round back and the
// engagement moves back to remediation. A requested round is declined
// instead.
func (s *Service) Cancel(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, reason string) (Retest, error) {
	return s.close(ctx, sc, a, eid, rid, version, reason, StateCancelled)
}

func (s *Service) close(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32, reason string,
	to State,
) (Retest, error) {
	text, err := cleanText("reason", reason, lifecycle.MaxReason, true)
	if err != nil {
		return Retest{}, err
	}
	var out Retest
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := lockEngagement(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		r, err := lockRetest(ctx, q, eid, rid, version)
		if err != nil {
			return err
		}
		want, kind, action := StateRequested, lifecycle.KindRetestDeclined, audit.ActionRetestDecline
		if to == StateCancelled {
			want, kind, action = StateInProgress, lifecycle.KindRetestCancelled, audit.ActionRetestCancel
		}
		if State(r.State) != want {
			return ErrState
		}
		at := s.now().UTC()
		details := map[string]string{"retest_id": rid.String(), "number": fmt.Sprint(r.Number)}
		if to == StateCancelled {
			restored, err := s.finish(ctx, q, record, a, eid, rid, st, at, func(f store.LockRetestFindingsRow) remediation.Status {
				return remediation.Status(f.PrevStatus.String)
			})
			if err != nil {
				return err
			}
			details["findings"] = fmt.Sprint(restored)
		}
		if err := q.CloseRetest(ctx, store.CloseRetestParams{
			State: store.RetestsState(to), ClosedBy: id.NullID{ID: a.UserID, Valid: true}, ClosedAt: sql.NullTime{Time: at, Valid: true},
			CloseReason: text, ID: rid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("closing retest: %w", err)
		}
		tid, err := timeline(ctx, q, a, eid, rid, kind, nil, text, at)
		if err != nil {
			return err
		}
		details["timeline_event_id"] = tid.String()
		s.mac(details, "reason", lifecycle.ReasonMACPurpose, text)
		record(a.Event(action, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	return out, err
}

// finish ends a round in progress of an engagement in state st: every
// finding still retest_pending gets the status status returns, and an
// engagement in retest moves back to remediation (no warnings). It returns
// the number of findings changed.
func (s *Service) finish(ctx context.Context, q *store.Queries, record func(audit.Event), a audit.Actor, eid, rid id.ID,
	st lifecycle.State, at time.Time, status func(store.LockRetestFindingsRow) remediation.Status,
) (int, error) {
	findings, err := q.LockRetestFindings(ctx, store.LockRetestFindingsParams{RetestID: rid, EngagementID: eid})
	if err != nil {
		return 0, fmt.Errorf("locking retest findings: %w", err)
	}
	n := 0
	for _, f := range findings {
		from := remediation.Status(f.RemediationStatus)
		to := status(f)
		// Only the round's own pending status is replaced (another change
		// cannot happen while it is pending, but a status that is not
		// pending any more is left alone).
		if from != remediation.StatusRetestPending || to == "" || to == from {
			continue
		}
		if _, err := remediation.Apply(ctx, q, a, eid, f.FindingID, from, to, "", remediation.SurfaceInternal, at); err != nil {
			return 0, err
		}
		n++
	}
	if st == lifecycle.Retest {
		if _, err := lifecycle.Move(ctx, q, s.keys, record, a, eid, st, lifecycle.Remediation, nil, "", at); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// SetResult records the result of finding fid in a round in progress, last
// read at version (the result's), with a Markdown note that may reference
// the result's evidence.
func (s *Service) SetResult(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid id.ID, version uint32,
	in ResultInput,
) (Finding, error) {
	result := Result(in.Result)
	if !slices.Contains(Results, result) {
		return Finding{}, &InputError{Field: "result", Reason: ReasonInvalid}
	}
	note, ok := validate.Markdown(in.Note, MaxResultNote)
	switch {
	case !ok && utf8.ValidString(in.Note) && validate.MarkdownLength(in.Note) > MaxResultNote:
		return Finding{}, &InputError{Field: "note", Reason: ReasonTooLong}
	case !ok:
		return Finding{}, &InputError{Field: "note", Reason: ReasonInvalid}
	}
	var doc markdown.Node
	raw := json.RawMessage("null")
	if note != "" {
		var err error
		if doc, err = markdown.ParseFor(ctx, sc.UserID.String(), note); err != nil {
			return Finding{}, err
		}
		if raw, err = json.Marshal(doc); err != nil {
			return Finding{}, fmt.Errorf("encoding note: %w", err)
		}
	}
	var out Finding
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		cur, err := q.LockRetestResult(ctx, store.LockRetestResultParams{RetestID: rid, FindingID: fid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking retest result: %w", err)
		}
		if cur.Version != version {
			return ErrVersionMismatch
		}
		if State(cur.State) != StateInProgress {
			return ErrState
		}
		if refs := markdown.EvidenceRefs(doc); len(refs) > 0 {
			have, err := q.ListRetestEvidenceNumbers(ctx, store.ListRetestEvidenceNumbersParams{RetestID: rid, FindingID: fid, EngagementID: eid})
			if err != nil {
				return fmt.Errorf("listing retest evidence: %w", err)
			}
			for _, n := range refs {
				if !slices.Contains(have, uint32(n)) { //nolint:gosec // G115: 1..markdown.MaxEvidenceNumber.
					return &InputError{Field: "note", Reason: ReasonUnknownEvidence}
				}
			}
		}
		at := s.now().UTC()
		if err := q.SetRetestResult(ctx, store.SetRetestResultParams{
			Result: sql.NullString{String: string(result), Valid: true}, Note: note, Doc: raw, DocVersion: markdown.Version,
			TestedBy: id.NullID{ID: a.UserID, Valid: true}, TestedAt: sql.NullTime{Time: at, Valid: true},
			RetestID: rid, FindingID: fid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("recording retest result: %w", err)
		}
		details := map[string]string{"retest_id": rid.String(), "finding_id": fid.String(), "result": string(result)}
		if cur.Result.Valid {
			details["previous"] = cur.Result.String
		}
		s.mac(details, "note", ResultNoteMACPurpose, note)
		record(a.Event(audit.ActionRetestResult, audit.OutcomeSuccess, eid, details))
		r, err := get(ctx, q, sc, eid, rid)
		if err != nil {
			return err
		}
		for _, f := range r.Findings {
			if f.ID == fid {
				out = f
			}
		}
		return nil
	})
	return out, err
}

// Complete completes a round in progress last read at version once every
// finding has a result: resolved and not_resolved become the findings'
// statuses, not_tested restores the status before the round, and an
// engagement in retest moves back to remediation.
func (s *Service) Complete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID, version uint32) (Retest, error) {
	var out Retest
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := lockEngagement(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		r, err := lockRetest(ctx, q, eid, rid, version)
		if err != nil {
			return err
		}
		if State(r.State) != StateInProgress {
			return ErrState
		}
		findings, err := q.LockRetestFindings(ctx, store.LockRetestFindingsParams{RetestID: rid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("locking retest findings: %w", err)
		}
		counts := map[Result]int{}
		for _, f := range findings {
			if !f.Result.Valid {
				return ErrResultsMissing
			}
			counts[Result(f.Result.String)]++
		}
		at := s.now().UTC()
		if _, err := s.finish(ctx, q, record, a, eid, rid, st, at, func(f store.LockRetestFindingsRow) remediation.Status {
			switch Result(f.Result.String) {
			case ResultResolved:
				return remediation.StatusResolved
			case ResultNotResolved:
				return remediation.StatusNotResolved
			default:
				return remediation.Status(f.PrevStatus.String)
			}
		}); err != nil {
			return err
		}
		if err := q.CloseRetest(ctx, store.CloseRetestParams{
			State: store.RetestsStateCompleted, ClosedBy: id.NullID{ID: a.UserID, Valid: true}, ClosedAt: sql.NullTime{Time: at, Valid: true},
			ID: rid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("closing retest: %w", err)
		}
		tid, err := timeline(ctx, q, a, eid, rid, lifecycle.KindRetestCompleted, nil, "", at)
		if err != nil {
			return err
		}
		record(a.Event(audit.ActionRetestComplete, audit.OutcomeSuccess, eid, map[string]string{
			"retest_id": rid.String(), "number": fmt.Sprint(r.Number), "timeline_event_id": tid.String(),
			"resolved": fmt.Sprint(counts[ResultResolved]), "not_resolved": fmt.Sprint(counts[ResultNotResolved]),
			"not_tested": fmt.Sprint(counts[ResultNotTested]),
		}))
		out, err = get(ctx, q, sc, eid, rid)
		return err
	})
	return out, err
}

func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}
