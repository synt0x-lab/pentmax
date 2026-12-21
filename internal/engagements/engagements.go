// Package engagements manages engagements and the users assigned to them.
//
// Invariants enforced here, not in the callers:
//   - Every read and every change goes through the caller's query scope:
//     an engagement outside it does not exist (ErrNotFound).
//   - Input is normalized and validated; the client is fixed at creation;
//     the report locale is one of the configured report locales
//     (Options.Locales); an engagement keeps a locale that was
//     removed from the configuration until it is changed.
//   - The owner is always assigned: creating an engagement or changing the
//     owner assigns the owner, and the owner's assignment cannot be removed
//     (ErrOwnerAssignment).
//   - Only active internal users (admins, pentesters) can be assigned or
//     made owner (ErrNotAssignable).
//   - Changes of the engagement require the version the caller last saw.
//     Assignments are a set: adding and removing are idempotent
//     and need no version.
//   - Every change is audited in its transaction, with IDs and
//     changed field names only.
//
// Authorization: the route policies decide who may call which function
// (originally every change was admin-only).
package engagements

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits of the stored fields, in characters (the API spec states the same).
const (
	MaxName        = 200
	MaxDescription = 10000
	// MaxEngagements bounds List until the list needs paging.
	MaxEngagements = 1000
)

// DefaultLocale is the report locale of engagements created without one,
// and the fallback language of reports and the finding library.
const DefaultLocale = "en"

var (
	// ErrNotFound means there is no such engagement within the scope.
	ErrNotFound = errors.New("engagement not found")
	// ErrVersionMismatch means the engagement changed since the caller read it.
	ErrVersionMismatch = errors.New("the engagement was changed in the meantime")
	// ErrNotAssignable means the user does not exist, is deactivated or is a
	// portal account.
	ErrNotAssignable = errors.New("the user cannot be assigned")
	// ErrOwnerAssignment means the removal of the owner's assignment.
	ErrOwnerAssignment = errors.New("the owner must stay assigned")
	// ErrPurged means the engagement is a tombstone, which cannot change.
	ErrPurged = errors.New("the engagement is purged")
	// ErrNotDraft means a deletion of an engagement that left the draft
	// state; it can only be cancelled and purged.
	ErrNotDraft = errors.New("only draft engagements can be deleted")
	// ErrLocaleLocked means a change of the report locale after the first
	// report version.
	ErrLocaleLocked = errors.New("the report locale is fixed by the existing report versions")
)

// FieldError reports an input field that is not valid.
type FieldError struct {
	// Field is the API name of the field, e.g. "report_locale".
	Field string
}

func (e *FieldError) Error() string { return "invalid value for " + e.Field }

// Ref names a referenced client or user. The ID of a tombstone's client
// is zero once the client is deleted; the name is a snapshot then.
type Ref struct {
	ID   id.ID
	Name string
}

// Summary is an engagement in the list.
type Summary struct {
	ID           id.ID
	Name         string
	Client       Ref
	Owner        Ref
	ReportLocale string
	State        lifecycle.State
	// StateChangedAt is nil for an engagement that never changed its state.
	StateChangedAt *time.Time
	Version        uint32
	CreatedAt      time.Time
	UpdatedAt      time.Time
	// OpenFindings counts the open findings by severity; List fills it.
	OpenFindings SeverityCounts
}

// SeverityCounts counts findings by severity.
type SeverityCounts struct {
	Critical, High, Medium, Low, Info int
}

func (c *SeverityCounts) add(severity string, n int) {
	switch severity {
	case "critical":
		c.Critical += n
	case "high":
		c.High += n
	case "medium":
		c.Medium += n
	case "low":
		c.Low += n
	default:
		c.Info += n
	}
}

// Tombstone says who purged an engagement, when, and how.
type Tombstone struct {
	At time.Time
	// By is the admin who purged it; zero for the retention purge.
	By Ref
	// Report says how the engagement was purged (Report.Mode) and what the
	// purge deleted.
	Report lifecycle.PurgeReport
}

// Member is an assigned user.
type Member struct {
	UserID      id.ID
	DisplayName string
	Email       string
	Role        identity.Role
	Active      bool
	AssignedAt  time.Time
}

// Engagement is an engagement with its team.
type Engagement struct {
	Summary
	Description string
	// Team is ordered by name.
	Team []Member
	// Transitions are the states the engagement can move into next.
	Transitions []lifecycle.State
	// Purged is set for a tombstone.
	Purged *Tombstone
}

// NewEngagement is the input of Create.
type NewEngagement struct {
	ClientID     id.ID
	Name         string
	Description  string
	ReportLocale string
	OwnerID      id.ID
}

// Update is the full editable state of an engagement (the client is fixed).
type Update struct {
	Name         string
	Description  string
	ReportLocale string
	OwnerID      id.ID
}

// BlobRemover removes the stored blobs of files whose metadata a committed
// change deleted (attachments.Service).
type BlobRemover interface {
	RemoveBlobs(ctx context.Context, fids []id.ID, why string)
}

// Service manages engagements.
type Service struct {
	q       *store.Queries
	audit   audit.Auditor
	locales []string
	blobs   BlobRemover
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Locales are the report locales engagements may choose
	// (reports.locales); nil allows DefaultLocale only.
	Locales []string
	// Blobs removes the files of a deleted engagement right after the
	// commit. Nil leaves them to the orphan sweeper.
	Blobs BlobRemover
}

// New returns an engagement service.
func New(o Options) *Service {
	locales := o.Locales
	if len(locales) == 0 {
		locales = []string{DefaultLocale}
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, locales: slices.Clone(locales), blobs: o.Blobs}
}

// List returns the engagements within the scope, ordered by name (at most
// MaxEngagements).
func (s *Service) List(ctx context.Context, sc policy.InternalScope) ([]Summary, error) {
	rows, err := s.q.ListEngagements(ctx, store.ListEngagementsParams{
		ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxEngagements,
	})
	if err != nil {
		return nil, fmt.Errorf("listing engagements: %w", err)
	}
	counts, err := s.q.CountOpenFindings(ctx, store.CountOpenFindingsParams{ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return nil, fmt.Errorf("counting open findings: %w", err)
	}
	open := make(map[id.ID]*SeverityCounts, len(rows))
	for _, c := range counts {
		if open[c.EngagementID] == nil {
			open[c.EngagementID] = &SeverityCounts{}
		}
		open[c.EngagementID].add(c.Severity, int(c.N))
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		sm := Summary{
			ID: r.ID, Name: r.Name, ReportLocale: r.ReportLocale, Version: r.Version,
			Client: clientRef(r.ClientID, r.ClientName, r.ClientNameSnapshot), Owner: Ref{ID: r.OwnerID, Name: r.OwnerName},
			State: lifecycle.State(r.State), StateChangedAt: timePtr(r.StateChangedAt),
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		}
		if c := open[r.ID]; c != nil {
			sm.OpenFindings = *c
		}
		out = append(out, sm)
	}
	return out, nil
}

// Get returns an engagement within the scope with its team.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, eid id.ID) (Engagement, error) {
	return get(ctx, s.q, sc, eid)
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (Engagement, error) {
	r, err := q.GetEngagement(ctx, store.GetEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Engagement{}, ErrNotFound
	}
	if err != nil {
		return Engagement{}, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := q.ListAssignments(ctx, store.ListAssignmentsParams{EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return Engagement{}, fmt.Errorf("listing assignments: %w", err)
	}
	e := Engagement{
		Summary: Summary{
			ID: r.ID, Name: r.Name, ReportLocale: r.ReportLocale, Version: r.Version,
			Client: clientRef(r.ClientID, r.ClientName, r.ClientNameSnapshot), Owner: Ref{ID: r.OwnerID, Name: r.OwnerName},
			State: lifecycle.State(r.State), StateChangedAt: timePtr(r.StateChangedAt),
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		},
		Description: r.Description,
		Team:        make([]Member, 0, len(rows)),
		Transitions: lifecycle.Next(lifecycle.State(r.State)),
	}
	if r.PurgedAt.Valid {
		report, err := lifecycle.ParsePurgeReport(r.PurgeReport)
		if err != nil {
			return Engagement{}, err
		}
		e.Purged = &Tombstone{At: r.PurgedAt.Time, Report: report}
		if r.PurgedBy.Valid {
			e.Purged.By = Ref{ID: r.PurgedBy.ID, Name: r.PurgerName.String}
		}
	}
	for _, m := range rows {
		role, _ := identity.ParseRole(m.Role)
		e.Team = append(e.Team, Member{
			UserID: m.UserID, DisplayName: m.DisplayName, Email: m.Email, Role: role,
			Active: !m.DeactivatedAt.Valid, AssignedAt: m.CreatedAt,
		})
	}
	return e, nil
}

// Create creates an engagement for a client and assigns its owner.
func (s *Service) Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, in NewEngagement) (Engagement, error) {
	name, description, locale, err := normalize(in.Name, in.Description, in.ReportLocale)
	if err != nil {
		return Engagement{}, err
	}
	if !slices.Contains(s.locales, locale) {
		return Engagement{}, &FieldError{Field: "report_locale"}
	}
	if in.ClientID.IsZero() {
		return Engagement{}, &FieldError{Field: "client_id"}
	}
	eid, err := id.New()
	if err != nil {
		return Engagement{}, err
	}
	var out Engagement
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		// The client must exist; its lock orders this insert with a
		// concurrent deletion of the client (which then sees the engagement).
		if _, err := q.LockClient(ctx, in.ClientID); errors.Is(err, sql.ErrNoRows) {
			return &FieldError{Field: "client_id"}
		} else if err != nil {
			return fmt.Errorf("locking client: %w", err)
		}
		if err := checkAssignable(ctx, q, in.OwnerID); err != nil {
			return err
		}
		if err := q.CreateEngagement(ctx, store.CreateEngagementParams{
			ID: eid, ClientID: id.NullID{ID: in.ClientID, Valid: true}, Name: name, Description: description, ReportLocale: locale, OwnerID: in.OwnerID,
		}); err != nil {
			return fmt.Errorf("creating engagement: %w", err)
		}
		if _, err := q.AddAssignment(ctx, store.AddAssignmentParams{EngagementID: eid, UserID: in.OwnerID}); err != nil {
			return fmt.Errorf("assigning owner: %w", err)
		}
		fields := []string{"name", "report_locale", "owner_id"}
		if description != "" {
			fields = append(fields, "description")
		}
		record(a.Event(audit.ActionEngagementCreate, audit.OutcomeSuccess, eid, map[string]string{
			"client_id": in.ClientID.String(), "owner_id": in.OwnerID.String(), "fields": strings.Join(fields, ","),
		}))
		record(a.Event(audit.ActionEngagementAssign, audit.OutcomeSuccess, eid, map[string]string{
			"user_id": in.OwnerID.String(), "reason": "owner",
		}))
		out, err = get(ctx, q, sc, eid)
		return err
	})
	return out, err
}

// Update replaces the editable fields of an engagement last read at
// version. A new owner who is not assigned is assigned. Of a closed or
// cancelled engagement only the owner changes (lifecycle.ErrFrozen).
func (s *Service) Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32, in Update) (Engagement, error) {
	name, description, locale, err := normalize(in.Name, in.Description, in.ReportLocale)
	if err != nil {
		return Engagement{}, err
	}
	var out Engagement
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		before, err := lock(ctx, q, sc, eid, version)
		if err != nil {
			return err
		}
		// A closed or cancelled engagement keeps its details; only the owner
		// may change (a user who leaves the team hands it over).
		if lifecycle.Frozen(lifecycle.State(before.State)) &&
			(name != before.Name || description != before.Description || locale != before.ReportLocale) {
			return lifecycle.ErrFrozen
		}
		// A locale removed from the configuration stays until it is changed.
		if locale != before.ReportLocale && !slices.Contains(s.locales, locale) {
			return &FieldError{Field: "report_locale"}
		}
		// The locale is fixed by the first report version: every version of a report speaks the same language.
		if locale != before.ReportLocale {
			n, err := q.CountEngagementReportVersions(ctx, eid)
			if err != nil {
				return fmt.Errorf("counting report versions: %w", err)
			}
			if n > 0 {
				return ErrLocaleLocked
			}
		}
		var changed []string
		for _, f := range []struct {
			name string
			diff bool
		}{
			{"name", name != before.Name},
			{"description", description != before.Description},
			{"report_locale", locale != before.ReportLocale},
			{"owner_id", in.OwnerID != before.OwnerID},
		} {
			if f.diff {
				changed = append(changed, f.name)
			}
		}
		if len(changed) == 0 { // an unchanged save keeps the version
			out, err = get(ctx, q, sc, eid)
			return err
		}
		if slices.Contains(changed, "owner_id") {
			if err := checkAssignable(ctx, q, in.OwnerID); err != nil {
				return err
			}
			added, err := q.AddAssignment(ctx, store.AddAssignmentParams{EngagementID: eid, UserID: in.OwnerID})
			if err != nil {
				return fmt.Errorf("assigning owner: %w", err)
			}
			if added > 0 {
				record(a.Event(audit.ActionEngagementAssign, audit.OutcomeSuccess, eid, map[string]string{
					"user_id": in.OwnerID.String(), "reason": "owner",
				}))
			}
		}
		if err := q.UpdateEngagement(ctx, store.UpdateEngagementParams{
			Name: name, Description: description, ReportLocale: locale, OwnerID: in.OwnerID, ID: eid,
		}); err != nil {
			return fmt.Errorf("updating engagement: %w", err)
		}
		record(a.Event(audit.ActionEngagementUpdate, audit.OutcomeSuccess, eid, map[string]string{"changed": strings.Join(changed, ",")}))
		out, err = get(ctx, q, sc, eid)
		return err
	})
	return out, err
}

// Delete deletes a draft engagement last read at version, with everything
// in it. Other engagements are cancelled or closed and then purged
// (ErrNotDraft).
func (s *Service) Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32) error {
	var fids []id.ID
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		row, err := lock(ctx, q, sc, eid, version)
		if err != nil {
			return err
		}
		if !lifecycle.Deletable(lifecycle.State(row.State)) {
			return ErrNotDraft
		}
		n, err := q.CountAssignments(ctx, eid)
		if err != nil {
			return fmt.Errorf("counting assignments: %w", err)
		}
		items, err := q.CountScopeItems(ctx, eid)
		if err != nil {
			return fmt.Errorf("counting scope items: %w", err)
		}
		if fids, err = q.ListEngagementAttachmentIDs(ctx, eid); err != nil {
			return fmt.Errorf("listing files: %w", err)
		}
		files := len(fids)
		roe, err := q.CountRulesOfEngagement(ctx, store.CountRulesOfEngagementParams{EngagementID: eid})
		if err != nil {
			return fmt.Errorf("counting rules of engagement: %w", err)
		}
		findings, err := q.CountFindings(ctx, eid)
		if err != nil {
			return fmt.Errorf("counting findings: %w", err)
		}
		// Findings, scope items, assignments, rules of engagement and file metadata
		// (general files and authorization documents) go with the engagement
		// (ON DELETE CASCADE). Without their wrapped keys the blobs are
		// unreadable at once; they are removed from the storage backend
		// right after the commit, and the orphan sweeper retries a failure.
		if err := q.DeleteEngagement(ctx, eid); err != nil {
			return fmt.Errorf("deleting engagement: %w", err)
		}
		record(a.Event(audit.ActionEngagementDelete, audit.OutcomeSuccess, eid, map[string]string{
			"assignments_deleted": fmt.Sprint(n), "scope_items_deleted": fmt.Sprint(items),
			"files_deleted": fmt.Sprint(files), "authorizations_deleted": fmt.Sprint(roe.Authorizations),
			"testing_windows_deleted": fmt.Sprint(roe.Windows), "emergency_contacts_deleted": fmt.Sprint(roe.Contacts),
			"findings_deleted": fmt.Sprint(findings),
		}))
		return nil
	})
	if err == nil && s.blobs != nil && len(fids) > 0 {
		s.blobs.RemoveBlobs(ctx, fids, "engagement deleted")
	}
	return err
}

// Assign assigns a user to an engagement. Assigning an assigned user
// changes nothing and records nothing.
func (s *Service) Assign(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, uid id.ID) error {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lockAny(ctx, q, sc, eid); err != nil {
			return err
		}
		if err := checkAssignable(ctx, q, uid); err != nil {
			return err
		}
		added, err := q.AddAssignment(ctx, store.AddAssignmentParams{EngagementID: eid, UserID: uid})
		if err != nil {
			return fmt.Errorf("assigning user: %w", err)
		}
		if added > 0 {
			record(a.Event(audit.ActionEngagementAssign, audit.OutcomeSuccess, eid, map[string]string{"user_id": uid.String()}))
		}
		return nil
	})
	if errors.Is(err, ErrNotAssignable) {
		s.audit.Record(ctx, a.Event(audit.ActionEngagementAssign, audit.OutcomeDenied, eid,
			map[string]string{"user_id": uid.String(), "reason": "not_assignable"}))
	}
	return err
}

// Unassign removes a user from an engagement; the user loses access with
// the next request. Removing a user who is not assigned changes nothing.
func (s *Service) Unassign(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, uid id.ID) error {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		row, err := lockAny(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		if row.OwnerID == uid {
			return ErrOwnerAssignment
		}
		removed, err := q.RemoveAssignment(ctx, store.RemoveAssignmentParams{EngagementID: eid, UserID: uid})
		if err != nil {
			return fmt.Errorf("removing assignment: %w", err)
		}
		if removed > 0 {
			record(a.Event(audit.ActionEngagementUnassign, audit.OutcomeSuccess, eid, map[string]string{"user_id": uid.String()}))
		}
		return nil
	})
	if errors.Is(err, ErrOwnerAssignment) {
		s.audit.Record(ctx, a.Event(audit.ActionEngagementUnassign, audit.OutcomeDenied, eid,
			map[string]string{"user_id": uid.String(), "reason": "owner_assignment"}))
	}
	return err
}

// lockAny locks an engagement within the scope, whatever its version, and
// refuses a tombstone.
func lockAny(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (store.LockEngagementForChangeRow, error) {
	row, err := q.LockEngagementForChange(ctx, store.LockEngagementForChangeParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return row, ErrNotFound
	}
	if err != nil {
		return row, fmt.Errorf("locking engagement: %w", err)
	}
	if lifecycle.State(row.State) == lifecycle.Purged {
		return row, ErrPurged
	}
	return row, nil
}

// lock locks an engagement within the scope and checks the caller's version.
func lock(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, version uint32) (store.LockEngagementForChangeRow, error) {
	row, err := lockAny(ctx, q, sc, eid)
	if err != nil {
		return row, err
	}
	if row.Version != version {
		return row, ErrVersionMismatch
	}
	return row, nil
}

// clientRef names the client of an engagement: the live client, or the
// snapshot a purge took.
func clientRef(cid id.NullID, live, snapshot sql.NullString) Ref {
	if live.Valid {
		return Ref{ID: cid.ID, Name: live.String}
	}
	return Ref{Name: snapshot.String}
}

func timePtr(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	return &t.Time
}

// checkAssignable requires an active internal account: portal accounts
// belong to clients, not to engagement teams.
func checkAssignable(ctx context.Context, q *store.Queries, uid id.ID) error {
	if uid.IsZero() {
		return ErrNotAssignable
	}
	u, err := q.GetAssignee(ctx, uid)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotAssignable
	}
	if err != nil {
		return fmt.Errorf("reading user: %w", err)
	}
	role, ok := identity.ParseRole(u.Role)
	// A data invariant of the team, not an access decision about the caller.
	if !ok || u.DeactivatedAt.Valid || !identity.SurfaceInternal.Allows(role) { // nosemgrep: pentmax.go.permission-check-outside-policy
		return ErrNotAssignable
	}
	return nil
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		err := fn(s.q.WithTx(tx), record)
		return mapForeignKey(err)
	})
}

// mysqlNoReferencedRow is ER_NO_REFERENCED_ROW_2: a foreign key target
// disappeared between the check and the insert. The checks hold locks, so
// this is a defensive mapping only.
const mysqlNoReferencedRow = 1452

func mapForeignKey(err error) error {
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == mysqlNoReferencedRow {
		return ErrNotAssignable
	}
	return err
}

func normalize(name, description, locale string) (string, string, string, error) {
	var ok bool
	if name, ok = validate.Line(name, 1, MaxName); !ok {
		return "", "", "", &FieldError{Field: "name"}
	}
	if description, ok = validate.Text(description, MaxDescription); !ok {
		return "", "", "", &FieldError{Field: "description"}
	}
	locale = strings.TrimSpace(locale)
	if locale == "" {
		locale = DefaultLocale
	}
	return name, description, locale, nil
}
