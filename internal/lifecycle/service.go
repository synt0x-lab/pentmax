package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits.
const (
	// MaxReason is the length of a transition's reason, in characters.
	MaxReason = 2000
	// MaxTimeline bounds the timeline until it needs paging.
	MaxTimeline = 1000
)

// ReasonMACPurpose is the purpose of the reason's MAC in the audit log
// (audit.Keyring.DetailMAC).
const ReasonMACPurpose = "engagement_timeline.reason"

// Kinds of timeline events.
const (
	// KindTransition is a state change.
	KindTransition = "transition"
	// KindFindingScope is an acknowledged scope warning of a finding's
	// affected assets.
	KindFindingScope = "finding_scope"
	// KindFindingFinal is a finalization or approval of a finding that
	// acknowledged warnings.
	KindFindingFinal = "finding_final"
	// KindFindingReopen is the reopening of a final finding, with its
	// required reason.
	KindFindingReopen = "finding_reopen"
	// KindReportFinal is the finalization of a report version, with the
	// warnings it acknowledged and their reason.
	KindReportFinal = "report_final"
	// KindReportPublished is the publication of a final report version to
	// the client's portal.
	KindReportPublished = "report_published"
	// KindReportWithdrawn is the withdrawal of a publication, with its
	// reason.
	KindReportWithdrawn = "report_withdrawn"
	// Retest rounds: requested, started (with the warnings it
	// acknowledged when the engagement was already in retest), declined or
	// cancelled (with the reason) and completed.
	KindRetestRequested = "retest_requested"
	KindRetestStarted   = "retest_started"
	KindRetestDeclined  = "retest_declined"
	KindRetestCancelled = "retest_cancelled"
	KindRetestCompleted = "retest_completed"
)

var (
	// ErrNotFound means there is no such engagement within the scope.
	ErrNotFound = errors.New("engagement not found")
	// ErrVersionMismatch means the engagement changed since the caller read it.
	ErrVersionMismatch = errors.New("the engagement was changed in the meantime")
	// ErrPurged means the engagement is a tombstone.
	ErrPurged = errors.New("the engagement is purged")
	// ErrInvalidTransition means the target state is not reachable from the
	// current one.
	ErrInvalidTransition = errors.New("the transition is not allowed")
	// ErrNotPurgeable means the engagement is neither closed nor cancelled.
	ErrNotPurgeable = errors.New("only closed or cancelled engagements can be purged")
	// ErrRetestInProgress means a retest round is in progress: the
	// engagement stays in retest until it is completed or cancelled.
	ErrRetestInProgress = errors.New("a retest round is in progress")
)

// WarningsError means the transition raises warnings that the request did
// not acknowledge exactly. Warnings are the ones raised now, sorted.
type WarningsError struct{ Warnings []string }

func (e *WarningsError) Error() string {
	return "unacknowledged warnings: " + strings.Join(e.Warnings, ",")
}

// Field error reasons (stable, part of the API).
const (
	ReasonRequired     = "required"
	ReasonInvalid      = "invalid"
	ReasonUnknownState = "unknown_state"
	ReasonMismatch     = "mismatch"
)

// FieldError rejects an input field.
type FieldError struct{ Field, Reason string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Reason }

// BlobRemover removes the stored blobs of files whose metadata a committed
// change deleted (attachments.Service) and says how many it removed and how
// many removals failed (for the purge report).
type BlobRemover interface {
	DeleteBlobs(ctx context.Context, fids []id.ID, why string) (removed, failed int)
}

// Service runs transitions and purges.
type Service struct {
	q     *store.Queries
	audit audit.Auditor
	keys  *audit.Keyring
	blobs BlobRemover
	now   func() time.Time
	log   *slog.Logger
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Keys make the MAC of a reason in the audit log (the audit keyring).
	Keys *audit.Keyring
	// Blobs removes the files of a purged engagement right after the commit.
	// Nil leaves them to the orphan sweeper.
	Blobs BlobRemover
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time
	// Log receives the retention loop's messages; nil discards them.
	Log *slog.Logger
}

// New returns a lifecycle service.
func New(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, keys: o.Keys, blobs: o.Blobs, now: now, log: log}
}

// TransitionInput is a request to move an engagement into To.
type TransitionInput struct {
	To string
	// Acknowledge must list exactly the warnings the transition raises.
	Acknowledge []string
	// Reason is required when warnings are acknowledged.
	Reason string
}

// Ref names a user.
type Ref struct {
	ID   id.ID
	Name string
}

// Event is an entry of the timeline.
type Event struct {
	ID   id.ID
	Kind string
	// From and To are set for transitions.
	From, To State
	// Finding is set for finding events; a deleted finding has a zero ID
	// and no title.
	Finding *FindingRef
	// Report is set for report events.
	Report *ReportRef
	// Retest is set for retest events.
	Retest *RetestRef
	// Warnings are the acknowledged codes, sorted.
	Warnings []string
	Reason   string
	Actor    Ref
	At       time.Time
}

// FindingRef names the finding of a timeline event.
type FindingRef struct {
	ID    id.ID
	Title string
}

// RetestRef names the retest round of a timeline event.
type RetestRef struct {
	ID     id.ID
	Number int
}

// ReportRef names the report version of a timeline event.
type ReportRef struct {
	ID     id.ID
	Number int
}

// Transition moves an engagement last read at version into in.To. Warnings
// raised by the preconditions must be acknowledged exactly, with a reason;
// otherwise nothing changes and a *WarningsError lists them. An engagement
// with a retest round in progress does not leave retest: the round is
// completed or cancelled instead (ErrRetestInProgress).
func (s *Service) Transition(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32, in TransitionInput) error {
	to, ok := ParseState(in.To)
	if !ok {
		return &FieldError{Field: "to", Reason: ReasonUnknownState}
	}
	reason, err := CleanReason(in.Reason)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		from, _, err := lock(ctx, q, sc, eid, version)
		if err != nil {
			return err
		}
		if !Allowed(from, to) {
			return ErrInvalidTransition
		}
		if from == Retest {
			n, err := q.CountRetestsInProgress(ctx, eid)
			if err != nil {
				return fmt.Errorf("counting retests: %w", err)
			}
			if n > 0 {
				return ErrRetestInProgress
			}
		}
		at := s.now().UTC()
		raised, err := Preconditions(ctx, q, eid, to, at)
		if err != nil {
			return err
		}
		if err := CheckAcknowledged(raised, in.Acknowledge, reason); err != nil {
			return err
		}
		_, err = Move(ctx, q, s.keys, record, a, eid, from, to, raised, reason, at)
		return err
	})
}

// CleanReason validates the reason of an acknowledgement (at most
// MaxReason characters of text).
func CleanReason(s string) (string, error) {
	reason, ok := validate.Text(s, MaxReason)
	if !ok {
		return "", &FieldError{Field: "reason", Reason: ReasonInvalid}
	}
	return reason, nil
}

// Preconditions reads the facts of engagement eid, locked in q's
// transaction, and returns the warnings a move into to raises at at.
func Preconditions(ctx context.Context, q *store.Queries, eid id.ID, to State, at time.Time) ([]string, error) {
	f, err := q.GetLifecycleFacts(ctx, store.GetLifecycleFactsParams{
		EngagementID: eid, At: at, ValidAt: sql.NullTime{Time: at, Valid: true},
	})
	if err != nil {
		return nil, fmt.Errorf("reading preconditions: %w", err)
	}
	return Warnings(to, Facts{
		InScopeItems: f.InScopeItems, Windows: f.Windows, WindowsNow: f.WindowsNow,
		Authorizations: f.Authorizations, AuthorizationsNow: f.AuthorizationsNow, Contacts: f.Contacts,
		OpenFindings: f.OpenFindings, FinalReport: f.FinalReports > 0, PublishedReport: f.PublishedReports > 0,
		RequestedRetests: f.RequestedRetests, FixReported: f.FixReportedFindings,
	}), nil
}

// CheckAcknowledged fails unless acknowledged lists exactly the raised
// warnings (a *WarningsError) and a reason comes with them (a *FieldError).
func CheckAcknowledged(raised, acknowledged []string, reason string) error {
	if !Acknowledges(acknowledged, raised) {
		if raised == nil {
			raised = []string{}
		}
		return &WarningsError{Warnings: raised}
	}
	if len(raised) > 0 && reason == "" {
		return &FieldError{Field: "reason", Reason: ReasonRequired}
	}
	return nil
}

// Move changes the state of engagement eid, locked in q's transaction, from
// from into to with the acknowledged warnings and their reason: the state,
// the vault shredding of a closure or cancellation, the timeline event and
// the audit event. It returns the timeline event's ID. keys makes the
// reason's MAC (nil: none).
func Move(ctx context.Context, q *store.Queries, keys *audit.Keyring, record func(audit.Event), a audit.Actor, eid id.ID,
	from, to State, raised []string, reason string, at time.Time,
) (id.ID, error) {
	if err := q.SetEngagementState(ctx, store.SetEngagementStateParams{
		State: string(to), StateChangedAt: sql.NullTime{Time: at, Valid: true}, ID: eid,
	}); err != nil {
		return id.ID{}, fmt.Errorf("changing state: %w", err)
	}
	tid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	// Closing or cancelling shreds the vault: the secrets of the client
	// are kept no longer than the engagement needs them.
	var shredded int64
	if to == Closed || to == Cancelled {
		if shredded, err = q.ShredEngagementVault(ctx, store.ShredEngagementVaultParams{
			ShreddedAt: sql.NullTime{Time: at, Valid: true}, EngagementID: eid,
		}); err != nil {
			return id.ID{}, fmt.Errorf("shredding vault: %w", err)
		}
	}
	var declined int
	if to == Closed {
		if declined, err = declineRequested(ctx, q, record, a, eid, at); err != nil {
			return id.ID{}, err
		}
	}
	warnings := strings.Join(raised, ",")
	if err := q.CreateTimelineEvent(ctx, store.CreateTimelineEventParams{
		ID: tid, EngagementID: eid, Kind: KindTransition,
		FromState: sql.NullString{String: string(from), Valid: true}, ToState: sql.NullString{String: string(to), Valid: true},
		Warnings: warnings, Reason: reason, ActorID: a.UserID, CreatedAt: at,
	}); err != nil {
		return id.ID{}, fmt.Errorf("recording timeline event: %w", err)
	}
	// The reason stays in the timeline, which the purge deletes; the
	// log keeps its MAC as proof.
	details := map[string]string{
		"from": string(from), "to": string(to), "warnings": warnings, "timeline_event_id": tid.String(),
	}
	if shredded > 0 {
		details["vault_shredded"] = fmt.Sprint(shredded)
	}
	if declined > 0 {
		details["retests_declined"] = fmt.Sprint(declined)
	}
	if reason != "" && keys != nil {
		details["reason_key_id"], details["reason_mac"] = keys.DetailMAC(ReasonMACPurpose, []byte(reason))
	}
	record(a.Event(audit.ActionEngagementTransition, audit.OutcomeSuccess, eid, details))
	return tid, nil
}

// declineRequested declines the retest rounds of engagement eid, locked in
// q's transaction, that are requested and not started, because the
// engagement is being closed. The reason stays
// empty: the transition's reason is internal, a decline reason is shown to
// the client, and an empty reason on a declined round means "declined by the
// closure". Each round gets its timeline event and audit event. It returns
// the number declined.
func declineRequested(ctx context.Context, q *store.Queries, record func(audit.Event), a audit.Actor, eid id.ID, at time.Time) (int, error) {
	rounds, err := q.LockRequestedRetests(ctx, eid)
	if err != nil {
		return 0, fmt.Errorf("locking requested retests: %w", err)
	}
	for _, r := range rounds {
		if err := q.CloseRetest(ctx, store.CloseRetestParams{
			State: store.RetestsStateDeclined, ClosedBy: id.NullID{ID: a.UserID, Valid: true}, ClosedAt: sql.NullTime{Time: at, Valid: true},
			CloseReason: "", ID: r.ID, EngagementID: eid,
		}); err != nil {
			return 0, fmt.Errorf("declining retest: %w", err)
		}
		tid, err := id.New()
		if err != nil {
			return 0, err
		}
		if err := q.CreateTimelineEvent(ctx, store.CreateTimelineEventParams{
			ID: tid, EngagementID: eid, Kind: KindRetestDeclined, RetestID: id.NullID{ID: r.ID, Valid: true},
			ActorID: a.UserID, CreatedAt: at,
		}); err != nil {
			return 0, fmt.Errorf("recording timeline event: %w", err)
		}
		record(a.Event(audit.ActionRetestDecline, audit.OutcomeSuccess, eid, map[string]string{
			"retest_id": r.ID.String(), "number": fmt.Sprint(r.Number), "timeline_event_id": tid.String(), "closure": "true",
		}))
	}
	return len(rounds), nil
}

// Timeline returns the timeline of an engagement within the scope, newest
// first (at most MaxTimeline events).
func (s *Service) Timeline(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Event, error) {
	if _, err := s.q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID}); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := s.q.ListTimeline(ctx, store.ListTimelineParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxTimeline,
	})
	if err != nil {
		return nil, fmt.Errorf("listing timeline: %w", err)
	}
	out := make([]Event, 0, len(rows))
	for _, r := range rows {
		var w []string
		if r.Warnings != "" {
			w = strings.Split(r.Warnings, ",")
		}
		e := Event{
			ID: r.ID, Kind: r.Kind, From: State(r.FromState.String), To: State(r.ToState.String), Warnings: w, Reason: r.Reason,
			Actor: Ref{ID: r.ActorID, Name: r.ActorName}, At: r.CreatedAt,
		}
		switch r.Kind {
		case KindTransition:
		case KindReportFinal, KindReportPublished, KindReportWithdrawn:
			e.Report = &ReportRef{ID: r.ReportVersionID.ID, Number: int(r.ReportNumber.Int32)}
		case KindRetestRequested, KindRetestStarted, KindRetestDeclined, KindRetestCancelled, KindRetestCompleted:
			e.Retest = &RetestRef{ID: r.RetestID.ID, Number: int(r.RetestNumber.Int32)}
		default:
			e.Finding = &FindingRef{ID: r.FindingID.ID, Title: r.FindingTitle.String}
		}
		out = append(out, e)
	}
	return out, nil
}

// Purge turns a closed or cancelled engagement last read at version into a
// tombstone: its retests, findings with their remediation history, report
// versions and summary, questionnaires, vault entries, scope, files, rules
// of engagement, timeline and team are deleted; the name, the owner, a
// snapshot of the client's name and who purged it when stay. confirmName must be the engagement's name. The blobs
// are removed right after the commit. Re-authentication is the caller's
// (route) concern.
func (s *Service) Purge(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32, confirmName string) error {
	var fids []id.ID
	var report PurgeReport
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		state, name, err := lock(ctx, q, sc, eid, version)
		if err != nil {
			return err
		}
		if !Purgeable(state) {
			return ErrNotPurgeable
		}
		if strings.TrimSpace(confirmName) != name {
			return &FieldError{Field: "confirm_name", Reason: ReasonMismatch}
		}
		fids, report, err = s.purgeLocked(ctx, q, record, a, eid, state, PurgeReport{Mode: PurgeManual})
		return err
	})
	var fe *FieldError
	switch {
	case err == nil:
		s.removeBlobs(ctx, a, eid, fids, report)
	case errors.Is(err, ErrNotPurgeable):
		s.audit.Record(ctx, a.Event(audit.ActionEngagementPurge, audit.OutcomeDenied, eid, map[string]string{"reason": "not_purgeable"}))
	case errors.As(err, &fe):
		s.audit.Record(ctx, a.Event(audit.ActionEngagementPurge, audit.OutcomeDenied, eid, map[string]string{"reason": "name_mismatch"}))
	}
	return err
}

// purgeLocked deletes the content of engagement eid, locked in q's
// transaction in a purgeable state, and writes the tombstone with its
// report. report carries the mode (and the retention period); the counts
// are filled in. It returns the IDs of the deleted files, whose blobs the
// caller removes after the commit.
func (s *Service) purgeLocked(ctx context.Context, q *store.Queries, record func(audit.Event), a audit.Actor, eid id.ID,
	state State, report PurgeReport,
) ([]id.ID, PurgeReport, error) {
	fids, err := q.ListEngagementAttachmentIDs(ctx, eid)
	if err != nil {
		return nil, report, fmt.Errorf("listing files: %w", err)
	}
	counts, err := countContent(ctx, q, eid)
	if err != nil {
		return nil, report, err
	}
	for _, p := range []struct {
		what string
		del  func(context.Context, id.ID) error
	}{
		// The timeline first: its finding references would be cleared
		// one by one otherwise, and it references report versions.
		{"timeline", q.PurgeTimeline},
		// Retest reports refer to their round and to a report version:
		// they go before both. Their downloads and
		// publications go with them (ON DELETE CASCADE).
		{"retest report versions", q.PurgeRetestReportVersions},
		// Retests with their findings, results and evidence rows; the
		// timeline referenced them.
		{"retests", q.PurgeRetests},
		// The remediation history and the findings of report versions
		// reference findings (and versions).
		{"remediation history", q.PurgeRemediationEvents},
		{"report version findings", q.PurgeReportVersionFindings},
		// Checklist runs with their items and finding links (ON DELETE
		// CASCADE); the links reference findings.
		{"checklists", q.PurgeChecklistRuns},
		{"findings", q.PurgeFindings},
		// Downloads and publications before their versions, the versions
		// before the files: they reference their PDFs.
		{"report downloads", q.PurgeReportDownloads},
		{"report publications", q.PurgeReportPublications},
		{"report versions", q.PurgeReportVersions},
		{"report summary", q.PurgeReportSummary},
		{"files", q.PurgeAttachments},
		{"authorizations", q.PurgeTestingAuthorizations},
		{"testing windows", q.PurgeTestingWindows},
		{"emergency contacts", q.PurgeEmergencyContacts},
		{"questionnaires", q.PurgeQuestionnaires},
		{"vault entries", q.PurgeVaultEntries},
		{"imports", q.PurgeToolImports},
		{"scope items", q.PurgeScopeItems},
		{"assignments", q.PurgeAssignments},
	} {
		if err := p.del(ctx, eid); err != nil {
			return nil, report, fmt.Errorf("purging %s: %w", p.what, err)
		}
	}
	counts["files"] = int64(len(fids))
	report.Deleted = counts
	report.Files = len(fids)
	raw, err := report.marshal()
	if err != nil {
		return nil, report, err
	}
	at := s.now().UTC()
	if err := q.TombstoneEngagement(ctx, store.TombstoneEngagementParams{
		At: sql.NullTime{Time: at, Valid: true}, PurgedBy: id.NullID{ID: a.UserID, Valid: !a.UserID.IsZero()},
		PurgeReport: raw, ID: eid,
	}); err != nil {
		return nil, report, fmt.Errorf("writing tombstone: %w", err)
	}
	details := map[string]string{"from": string(state), "mode": report.Mode}
	if report.Mode == PurgeRetention {
		details["retention_days"] = fmt.Sprint(report.RetentionDays)
	}
	for k, n := range counts {
		details[k+"_deleted"] = fmt.Sprint(n)
	}
	record(a.Event(audit.ActionEngagementPurge, audit.OutcomeSuccess, eid, details))
	return fids, report, nil
}

// countContent counts what a purge of engagement eid, locked in q's
// transaction, deletes. The keys are those of the purge report and, with
// "_deleted", of the audit event; "files" is added by the caller.
func countContent(ctx context.Context, q *store.Queries, eid id.ID) (map[string]int64, error) {
	out := map[string]int64{}
	for _, c := range []struct {
		key   string
		count func(context.Context, id.ID) (int64, error)
	}{
		{"assignments", q.CountAssignments},
		{"scope_items", q.CountScopeItems},
		{"timeline_events", q.CountTimelineEvents},
		{"findings", q.CountFindings},
		{"report_versions", q.CountEngagementReportVersions},
		{"report_downloads", q.CountEngagementReportDownloads},
		{"report_publications", q.CountEngagementReportPublications},
		{"questionnaires", q.CountQuestionnaires},
		{"vault_entries", q.CountVaultEntries},
		{"remediation_events", q.CountEngagementRemediationEvents},
		{"retests", q.CountRetests},
		{"imports", q.CountToolImports},
		{"checklists", q.CountChecklistRuns},
	} {
		n, err := c.count(ctx, eid)
		if err != nil {
			return nil, fmt.Errorf("counting %s: %w", strings.ReplaceAll(c.key, "_", " "), err)
		}
		out[c.key] = n
	}
	roe, err := q.CountRulesOfEngagement(ctx, store.CountRulesOfEngagementParams{EngagementID: eid})
	if err != nil {
		return nil, fmt.Errorf("counting rules of engagement: %w", err)
	}
	out["authorizations"] = roe.Authorizations
	out["testing_windows"] = roe.Windows
	out["emergency_contacts"] = roe.Contacts
	return out, nil
}

// removeBlobs removes the blobs of a committed purge of eid and completes
// its report with the outcome: the tombstone's report and an audit event.
// Without a BlobRemover the blobs are left to the orphan
// sweeper and the report says nothing about them; without files there is
// nothing to record.
func (s *Service) removeBlobs(ctx context.Context, a audit.Actor, eid id.ID, fids []id.ID, report PurgeReport) {
	if s.blobs == nil || len(fids) == 0 {
		return
	}
	removed, failed := s.blobs.DeleteBlobs(ctx, fids, "engagement purge")
	report.Blobs = &BlobOutcome{Removed: removed, Failed: failed}
	// The purge is committed; the request may be gone.
	ctx = context.WithoutCancel(ctx)
	raw, err := report.marshal()
	if err == nil {
		err = s.q.SetPurgeReport(ctx, store.SetPurgeReportParams{PurgeReport: raw, ID: eid})
	}
	if err != nil {
		s.log.WarnContext(ctx, "recording the file removal in the purge report failed",
			slog.String("engagement_id", eid.String()), slog.String("error", err.Error()))
	}
	outcome := audit.OutcomeSuccess
	if failed > 0 {
		outcome = audit.OutcomeFailure
	}
	s.audit.Record(ctx, a.Event(audit.ActionEngagementPurgeFiles, outcome, eid, map[string]string{
		"files": fmt.Sprint(len(fids)), "removed": fmt.Sprint(removed), "failed": fmt.Sprint(failed),
	}))
}

// lock locks an engagement within the scope, checks the caller's version
// and refuses a tombstone.
func lock(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, version uint32) (State, string, error) {
	row, err := q.LockEngagementForChange(ctx, store.LockEngagementForChangeParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("locking engagement: %w", err)
	}
	state := State(row.State)
	if state == Purged {
		return state, row.Name, ErrPurged
	}
	if row.Version != version {
		return state, row.Name, ErrVersionMismatch
	}
	return state, row.Name, nil
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}
