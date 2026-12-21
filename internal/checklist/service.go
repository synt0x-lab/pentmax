package checklist

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

var (
	// ErrNotFound means there is no such template, or no such engagement,
	// run or item in the caller's scope.
	ErrNotFound = errors.New("checklist not found")
	// ErrVersionMismatch means the template or item changed since the
	// caller read it.
	ErrVersionMismatch = errors.New("the checklist was changed in the meantime")
	// ErrTooMany means the library has MaxTemplates templates, or the
	// engagement MaxRuns runs.
	ErrTooMany = errors.New("too many checklists")
	// ErrTemplateChanged means the template changed while a run was being
	// made from it; trying again copies the new version.
	ErrTemplateChanged = errors.New("the checklist template changed while it was copied")
	// ErrBuiltin refuses to change or delete a built-in template;
	// a copy of it can be changed.
	ErrBuiltin = errors.New("built-in checklist templates cannot be changed or deleted")
)

// ReasonUnknownTemplate names a template that does not exist.
const ReasonUnknownTemplate = "unknown_template"

// Status is the state of a run's item.
type Status string

// The statuses of an item.
const (
	StatusOpen          Status = "open"
	StatusPassed        Status = "passed"
	StatusFinding       Status = "finding"
	StatusNotApplicable Status = "not_applicable"
)

// Valid reports whether s is a known status.
func (s Status) Valid() bool {
	return s == StatusOpen || s == StatusPassed || s == StatusFinding || s == StatusNotApplicable
}

// Ref names a user.
type Ref = findings.Ref

// TemplateSummary is a template in the list.
type TemplateSummary struct {
	ID                   id.ID
	Name, Description    string
	Sections, ItemCount  int
	Version              uint32
	CreatedAt, UpdatedAt time.Time
	// BuiltinKey and Source are set for built-in templates only.
	BuiltinKey string
	Source     *Source
}

// Builtin reports whether the template is shipped with Pentmax.
func (t TemplateSummary) Builtin() bool { return t.BuiltinKey != "" }

// Template is a template with its content.
type Template struct {
	TemplateSummary
	Content Content
	// CreatedBy and UpdatedBy are nil for built-in templates.
	CreatedBy, UpdatedBy *Ref
}

// Counts are the items of a run by status.
type Counts struct {
	Total, Open, Passed, Finding, NotApplicable int
}

// Run is a checklist of an engagement.
type Run struct {
	ID   id.ID
	Name string
	// TemplateID is the template the items were copied from, nil when it
	// was deleted since.
	TemplateID      *id.ID
	TemplateVersion uint32
	CreatedBy       Ref
	CreatedAt       time.Time
	Counts          Counts
}

// LinkedFinding is a finding an item points to.
type LinkedFinding struct {
	ID              id.ID
	Title, Severity string
}

// RunItem is one item of a run.
type RunItem struct {
	ID                  id.ID
	Section, Title, Ref string
	Guidance            string
	GuidanceDoc         markdown.Node
	Status              Status
	Note                string
	Findings            []LinkedFinding
	UpdatedBy           *Ref
	UpdatedAt           *time.Time
	Version             uint32
}

// RunDetail is a run with its items in order.
type RunDetail struct {
	Run
	Items []RunItem
}

// ItemInput is the new state of an item.
type ItemInput struct {
	Status     Status
	Note       string
	FindingIDs []id.ID
}

// Service manages checklist templates and runs.
type Service struct {
	q     *store.Queries
	audit audit.Auditor
	now   func() time.Time
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Now defaults to time.Now.
	Now func() time.Time
}

// New returns a checklist service.
func New(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, now: now}
}

// ListTemplates returns the templates ordered by name.
func (s *Service) ListTemplates(ctx context.Context) ([]TemplateSummary, error) {
	rows, err := s.q.ListChecklistTemplates(ctx, MaxTemplates+MaxBuiltins)
	if err != nil {
		return nil, fmt.Errorf("listing checklist templates: %w", err)
	}
	out := make([]TemplateSummary, 0, len(rows))
	for _, r := range rows {
		out = append(out, TemplateSummary{
			ID: r.ID, Name: r.Name, Description: r.Description, ItemCount: int(r.ItemCount),
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
			BuiltinKey: r.BuiltinKey.String,
			Source:     sourceOf(r.BuiltinKey, r.SourceName, r.SourceVersion, r.SourceUrl, r.License, r.LicenseUrl),
		})
	}
	return out, nil
}

func sourceOf(key sql.NullString, name, version, url, license, licenseURL string) *Source {
	if !key.Valid {
		return nil
	}
	return &Source{Name: name, Version: version, URL: url, License: license, LicenseURL: licenseURL}
}

func refOf(user id.NullID, name sql.NullString) *Ref {
	if !user.Valid {
		return nil
	}
	return &Ref{ID: user.ID, Name: name.String}
}

// GetTemplate returns a template with its content.
func (s *Service) GetTemplate(ctx context.Context, tid id.ID) (Template, error) {
	return getTemplate(ctx, s.q, tid)
}

func getTemplate(ctx context.Context, q *store.Queries, tid id.ID) (Template, error) {
	r, err := q.GetChecklistTemplate(ctx, tid)
	if errors.Is(err, sql.ErrNoRows) {
		return Template{}, ErrNotFound
	}
	if err != nil {
		return Template{}, fmt.Errorf("reading checklist template: %w", err)
	}
	c, err := decodeContent(r.Content)
	if err != nil {
		return Template{}, fmt.Errorf("decoding checklist template %s: %w", tid, err)
	}
	return Template{
		TemplateSummary: TemplateSummary{
			ID: r.ID, Name: r.Name, Description: r.Description, Sections: len(c.Sections), ItemCount: int(r.ItemCount),
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
			BuiltinKey: r.BuiltinKey.String,
			Source:     sourceOf(r.BuiltinKey, r.SourceName, r.SourceVersion, r.SourceUrl, r.License, r.LicenseUrl),
		},
		Content:   c,
		CreatedBy: refOf(r.CreatedBy, r.CreatorName), UpdatedBy: refOf(r.UpdatedBy, r.UpdaterName),
	}, nil
}

// CreateTemplate adds a template.
func (s *Service) CreateTemplate(ctx context.Context, a audit.Actor, in TemplateInput) (Template, error) {
	return s.createTemplate(ctx, a, in, nil)
}

// CopyTemplate adds an editable copy of a template, built-in or not, named
// name or "Copy of <name>". The copy of a built-in template keeps its
// attribution in the description and says that it may have been changed,
// as CC BY-SA 4.0 asks of adaptations.
func (s *Service) CopyTemplate(ctx context.Context, a audit.Actor, tid id.ID, name string) (Template, error) {
	t, err := s.GetTemplate(ctx, tid)
	if err != nil {
		return Template{}, err
	}
	if strings.TrimSpace(name) == "" {
		name, _ = shorten("Copy of "+t.Name, MaxNameLength)
	}
	desc := t.Description
	if t.Builtin() {
		note := "This is an editable copy of the built-in template “" + t.Name + "”; it may have been changed since it was copied."
		if utf8.RuneCountInString(desc)+2+utf8.RuneCountInString(note) <= MaxDescription {
			desc += "\n\n" + note
		}
	}
	return s.createTemplate(ctx, a, TemplateInput{Name: name, Description: desc, Content: t.Content},
		map[string]string{"copied_from": tid.String()})
}

func (s *Service) createTemplate(ctx context.Context, a audit.Actor, in TemplateInput, extra map[string]string) (Template, error) {
	in, content, err := s.prepare(ctx, a, in)
	if err != nil {
		return Template{}, err
	}
	tid, err := id.New()
	if err != nil {
		return Template{}, err
	}
	user := id.NullID{ID: a.UserID, Valid: true}
	var out Template
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		// Concurrent creations may both pass the count: the cap bounds
		// growth, it is not an exact quota.
		if n, err := q.CountChecklistTemplates(ctx); err != nil {
			return fmt.Errorf("counting checklist templates: %w", err)
		} else if n >= MaxTemplates {
			return ErrTooMany
		}
		if err := q.CreateChecklistTemplate(ctx, store.CreateChecklistTemplateParams{
			ID: tid, Name: in.Name, Description: in.Description, Content: content,
			ItemCount: uint16(in.Content.ItemCount()), CreatedBy: user, UpdatedBy: user, //nolint:gosec // at most MaxItems
		}); err != nil {
			return fmt.Errorf("creating checklist template: %w", err)
		}
		details := contentDetails(in.Content)
		maps.Copy(details, extra)
		record(a.Event(audit.ActionChecklistTemplateCreate, audit.OutcomeSuccess, tid, details))
		out, err = getTemplate(ctx, q, tid)
		return err
	})
	return out, err
}

// UpdateTemplate replaces a template last read at version. Runs made from
// it keep their items.
func (s *Service) UpdateTemplate(ctx context.Context, a audit.Actor, tid id.ID, version uint32, in TemplateInput) (Template, error) {
	in, content, err := s.prepare(ctx, a, in)
	if err != nil {
		return Template{}, err
	}
	var out Template
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockTemplate(ctx, q, tid, version); err != nil {
			return err
		}
		before, err := getTemplate(ctx, q, tid)
		if err != nil {
			return err
		}
		var changed []string
		if before.Name != in.Name {
			changed = append(changed, "name")
		}
		if before.Description != in.Description {
			changed = append(changed, "description")
		}
		if old, _ := json.Marshal(before.Content); string(old) != content {
			changed = append(changed, "content")
		}
		if len(changed) == 0 { // an unchanged save keeps the version
			out = before
			return nil
		}
		if err := q.UpdateChecklistTemplate(ctx, store.UpdateChecklistTemplateParams{
			Name: in.Name, Description: in.Description, Content: content,
			ItemCount: uint16(in.Content.ItemCount()), UpdatedBy: id.NullID{ID: a.UserID, Valid: true}, ID: tid, //nolint:gosec // at most MaxItems
		}); err != nil {
			return fmt.Errorf("updating checklist template: %w", err)
		}
		details := contentDetails(in.Content)
		details["changed"] = strings.Join(changed, ",")
		record(a.Event(audit.ActionChecklistTemplateUpdate, audit.OutcomeSuccess, tid, details))
		out, err = getTemplate(ctx, q, tid)
		return err
	})
	return out, err
}

// DeleteTemplate removes a template last read at version. Runs made from
// it keep their items; their reference is cleared.
func (s *Service) DeleteTemplate(ctx context.Context, a audit.Actor, tid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockTemplate(ctx, q, tid, version); err != nil {
			return err
		}
		if err := q.DeleteChecklistTemplate(ctx, tid); err != nil {
			return fmt.Errorf("deleting checklist template: %w", err)
		}
		record(a.Event(audit.ActionChecklistTemplateDelete, audit.OutcomeSuccess, tid, nil))
		return nil
	})
}

// prepare validates a template and parses its guidance once, so that
// Markdown a run could not use is refused when the template is saved.
func (s *Service) prepare(ctx context.Context, a audit.Actor, in TemplateInput) (TemplateInput, string, error) {
	in, err := normalize(in)
	if err != nil {
		return in, "", err
	}
	if _, err := parseGuidance(ctx, a.UserID.String(), in.Content); err != nil {
		return in, "", err
	}
	b, err := json.Marshal(in.Content)
	if err != nil {
		return in, "", err
	}
	return in, string(b), nil
}

func lockTemplate(ctx context.Context, q *store.Queries, tid id.ID, version uint32) error {
	r, err := q.LockChecklistTemplate(ctx, tid)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking checklist template: %w", err)
	}
	if r.BuiltinKey.Valid {
		return ErrBuiltin
	}
	if r.Version != version {
		return ErrVersionMismatch
	}
	return nil
}

func contentDetails(c Content) map[string]string {
	return map[string]string{"sections": strconv.Itoa(len(c.Sections)), "items": strconv.Itoa(c.ItemCount())}
}

// ListRuns returns the runs of an engagement in the order they were made.
func (s *Service) ListRuns(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Run, error) {
	if err := s.checkEngagement(ctx, sc, eid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListChecklistRuns(ctx, store.ListChecklistRunsParams{EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return nil, fmt.Errorf("listing checklists: %w", err)
	}
	out := make([]Run, 0, len(rows))
	for _, r := range rows {
		out = append(out, Run{
			ID: r.ID, Name: r.Name, TemplateID: nullID(r.TemplateID), TemplateVersion: r.TemplateVersion,
			CreatedBy: Ref{ID: r.CreatedBy, Name: r.CreatorName}, CreatedAt: r.CreatedAt,
			Counts: Counts{
				Total: int(r.Total), Open: int(r.OpenItems), Passed: int(r.PassedItems), Finding: int(r.FindingItems),
				NotApplicable: int(r.NotApplicableItems),
			},
		})
	}
	return out, nil
}

// GetRun returns a run with its items. viewer parses guidance of an older
// tree format again (one parse per user).
func (s *Service) GetRun(ctx context.Context, sc policy.InternalScope, viewer, eid, rid id.ID) (RunDetail, error) {
	return getRun(ctx, s.q, sc, viewer, eid, rid)
}

func getRun(ctx context.Context, q *store.Queries, sc policy.InternalScope, viewer, eid, rid id.ID) (RunDetail, error) {
	r, err := q.GetChecklistRun(ctx, store.GetChecklistRunParams{ID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return RunDetail{}, ErrNotFound
	}
	if err != nil {
		return RunDetail{}, fmt.Errorf("reading checklist: %w", err)
	}
	rows, err := q.ListChecklistItems(ctx, store.ListChecklistItemsParams{RunID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return RunDetail{}, fmt.Errorf("reading checklist items: %w", err)
	}
	links, err := q.ListChecklistItemFindings(ctx, store.ListChecklistItemFindingsParams{
		RunID: rid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if err != nil {
		return RunDetail{}, fmt.Errorf("reading checklist findings: %w", err)
	}
	linked := map[id.ID][]LinkedFinding{}
	for _, l := range links {
		linked[l.ItemID] = append(linked[l.ItemID], LinkedFinding{ID: l.ID, Title: l.Title, Severity: l.Severity})
	}
	out := RunDetail{
		Run: Run{
			ID: r.ID, Name: r.Name, TemplateID: nullID(r.TemplateID), TemplateVersion: r.TemplateVersion,
			CreatedBy: Ref{ID: r.CreatedBy, Name: r.CreatorName}, CreatedAt: r.CreatedAt,
		},
		Items: make([]RunItem, 0, len(rows)),
	}
	for _, it := range rows {
		item := RunItem{
			ID: it.ID, Section: it.Section, Title: it.Title, Ref: it.Ref, Guidance: it.Guidance,
			Status: Status(it.Status), Note: it.Note, Version: it.Version, Findings: linked[it.ID],
		}
		if item.Findings == nil {
			item.Findings = []LinkedFinding{}
		}
		if it.DocVersion != markdown.Version || json.Unmarshal(it.GuidanceDoc, &item.GuidanceDoc) != nil {
			// Trees of an older format are made again; nothing is written on a read.
			if item.GuidanceDoc, err = markdown.ParseFor(ctx, viewer.String(), it.Guidance); err != nil {
				return RunDetail{}, err
			}
		}
		if it.UpdatedBy.Valid {
			item.UpdatedBy = &Ref{ID: it.UpdatedBy.ID, Name: it.UpdaterName.String}
		}
		if it.UpdatedAt.Valid {
			t := it.UpdatedAt.Time
			item.UpdatedAt = &t
		}
		out.Counts.count(item.Status)
		out.Items = append(out.Items, item)
	}
	return out, nil
}

func (c *Counts) count(st Status) {
	c.Total++
	switch st {
	case StatusOpen:
		c.Open++
	case StatusPassed:
		c.Passed++
	case StatusFinding:
		c.Finding++
	case StatusNotApplicable:
		c.NotApplicable++
	}
}

// CreateRun copies a template's items into a new run of the engagement.
// name defaults to the template's name.
func (s *Service) CreateRun(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, tid id.ID, name string) (RunDetail, error) {
	if err := s.checkEngagement(ctx, sc, eid); err != nil {
		return RunDetail{}, err
	}
	t, err := s.GetTemplate(ctx, tid)
	if errors.Is(err, ErrNotFound) {
		return RunDetail{}, &FieldError{Field: "template_id", Reason: ReasonUnknownTemplate}
	}
	if err != nil {
		return RunDetail{}, err
	}
	if name == "" {
		name = t.Name
	} else {
		var ok bool
		if name, ok = validate.Line(name, 1, MaxNameLength); !ok {
			return RunDetail{}, &FieldError{Field: "name", Reason: lineReason(name, MaxNameLength)}
		}
	}
	// Parsed before the transaction: up to MaxItems parses.
	docs, err := parseGuidance(ctx, a.UserID.String(), t.Content)
	if err != nil {
		return RunDetail{}, err
	}
	rid, err := id.New()
	if err != nil {
		return RunDetail{}, err
	}
	var out RunDetail
	// The items are up to MaxItems INSERTs of one statement, prepared once
	// (inTx, db.StmtCache).
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if n, err := q.CountChecklistRuns(ctx, eid); err != nil {
			return fmt.Errorf("counting checklists: %w", err)
		} else if n >= MaxRuns {
			return ErrTooMany
		}
		cur, err := q.ShareChecklistTemplate(ctx, tid)
		if errors.Is(err, sql.ErrNoRows) {
			return &FieldError{Field: "template_id", Reason: ReasonUnknownTemplate}
		}
		if err != nil {
			return fmt.Errorf("locking checklist template: %w", err)
		}
		if cur.Version != t.Version {
			return ErrTemplateChanged
		}
		if err := q.CreateChecklistRun(ctx, store.CreateChecklistRunParams{
			ID: rid, EngagementID: eid, Name: name, TemplateID: id.NullID{ID: tid, Valid: true},
			TemplateVersion: t.Version, CreatedBy: a.UserID,
		}); err != nil {
			return fmt.Errorf("creating checklist: %w", err)
		}
		pos := 0
		for _, sec := range t.Content.Sections {
			for _, it := range sec.Items {
				iid, err := id.New()
				if err != nil {
					return err
				}
				if err := q.CreateChecklistItem(ctx, store.CreateChecklistItemParams{
					ID: iid, EngagementID: eid, RunID: rid, Position: uint16(pos), Section: sec.Title,
					Title: it.Title, Ref: it.Ref, Guidance: it.Guidance, GuidanceDoc: docs[pos], DocVersion: markdown.Version,
				}); err != nil {
					return fmt.Errorf("creating checklist item: %w", err)
				}
				pos++
			}
		}
		record(a.Event(audit.ActionChecklistCreate, audit.OutcomeSuccess, eid, map[string]string{
			"checklist_id": rid.String(), "template_id": tid.String(),
			"template_version": strconv.FormatUint(uint64(t.Version), 10), "items": strconv.Itoa(pos),
		}))
		out, err = getRun(ctx, q, sc, a.UserID, eid, rid)
		return err
	})
	return out, err
}

// DeleteRun removes a run with its items.
func (s *Service) DeleteRun(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid id.ID) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		items, err := q.CountChecklistRunItems(ctx, store.CountChecklistRunItemsParams{RunID: rid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("counting checklist items: %w", err)
		}
		n, err := q.DeleteChecklistRun(ctx, store.DeleteChecklistRunParams{ID: rid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("deleting checklist: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		record(a.Event(audit.ActionChecklistDelete, audit.OutcomeSuccess, eid, map[string]string{
			"checklist_id": rid.String(), "items": strconv.FormatInt(items, 10),
		}))
		return nil
	})
}

// UpdateItem sets the status, note and findings of an item last read at
// version, and returns the run.
func (s *Service) UpdateItem(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, iid id.ID, version uint32,
	in ItemInput,
) (RunDetail, error) {
	in, err := normalizeItem(in)
	if err != nil {
		return RunDetail{}, err
	}
	var out RunDetail
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := q.LockChecklistItem(ctx, store.LockChecklistItemParams{ID: iid, RunID: rid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking checklist item: %w", err)
		}
		if before.Version != version {
			return ErrVersionMismatch
		}
		if len(in.FindingIDs) > 0 {
			n, err := q.CountEngagementFindings(ctx, store.CountEngagementFindingsParams{EngagementID: eid, Ids: in.FindingIDs})
			if err != nil {
				return fmt.Errorf("checking findings: %w", err)
			}
			if int(n) != len(in.FindingIDs) {
				return &FieldError{Field: "finding_ids", Reason: ReasonUnknownFinding}
			}
		}
		linked, err := q.ListChecklistItemFindingIDs(ctx, store.ListChecklistItemFindingIDsParams{ItemID: iid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("reading checklist findings: %w", err)
		}
		var changed []string
		if Status(before.Status) != in.Status {
			changed = append(changed, "status")
		}
		if before.Note != in.Note {
			changed = append(changed, "note")
		}
		if !sameIDs(linked, in.FindingIDs) {
			changed = append(changed, "findings")
		}
		if len(changed) > 0 {
			if err := q.UpdateChecklistItem(ctx, store.UpdateChecklistItemParams{
				Status: store.ChecklistItemsStatus(in.Status), Note: in.Note,
				UpdatedBy: id.NullID{ID: a.UserID, Valid: true}, UpdatedAt: sql.NullTime{Time: s.now().UTC(), Valid: true},
				ID: iid, EngagementID: eid,
			}); err != nil {
				return fmt.Errorf("updating checklist item: %w", err)
			}
			if err := q.DeleteChecklistItemFindings(ctx, store.DeleteChecklistItemFindingsParams{ItemID: iid, EngagementID: eid}); err != nil {
				return fmt.Errorf("updating checklist findings: %w", err)
			}
			for _, fid := range in.FindingIDs {
				if err := q.AddChecklistItemFinding(ctx, store.AddChecklistItemFindingParams{
					ItemID: iid, FindingID: fid, EngagementID: eid,
				}); err != nil {
					return fmt.Errorf("linking finding: %w", err)
				}
			}
			record(a.Event(audit.ActionChecklistItemUpdate, audit.OutcomeSuccess, eid, map[string]string{
				"checklist_id": rid.String(), "item_id": iid.String(), "status": string(in.Status),
				"findings": strconv.Itoa(len(in.FindingIDs)), "changed": strings.Join(changed, ","),
			}))
		}
		out, err = getRun(ctx, q, sc, a.UserID, eid, rid)
		return err
	})
	return out, err
}

func normalizeItem(in ItemInput) (ItemInput, error) {
	if !in.Status.Valid() {
		return in, &FieldError{Field: "status", Reason: ReasonInvalid}
	}
	note, ok := validate.Text(in.Note, MaxNote)
	if !ok {
		return in, &FieldError{Field: "note", Reason: textReason(in.Note, MaxNote)}
	}
	in.Note = note
	switch {
	case in.Status != StatusFinding && len(in.FindingIDs) > 0:
		return in, &FieldError{Field: "finding_ids", Reason: ReasonNotAllowed}
	case in.Status == StatusFinding && len(in.FindingIDs) == 0:
		return in, &FieldError{Field: "finding_ids", Reason: ReasonRequired}
	case len(in.FindingIDs) > MaxLinkedFindings:
		return in, &FieldError{Field: "finding_ids", Reason: ReasonTooMany}
	}
	ids := slices.Clone(in.FindingIDs)
	slices.SortFunc(ids, compareIDs)
	if len(slices.Compact(slices.Clone(ids))) != len(ids) {
		return in, &FieldError{Field: "finding_ids", Reason: ReasonDupe}
	}
	in.FindingIDs = ids
	return in, nil
}

func sameIDs(a, b []id.ID) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.SortFunc(a, compareIDs)
	slices.SortFunc(b, compareIDs)
	return slices.Equal(a, b)
}

func nullID(n id.NullID) *id.ID {
	if !n.Valid {
		return nil
	}
	v := n.ID
	return &v
}

func compareIDs(x, y id.ID) int { return strings.Compare(x.String(), y.String()) }

func (s *Service) checkEngagement(ctx context.Context, sc policy.InternalScope, eid id.ID) error {
	_, err := s.q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading engagement: %w", err)
	}
	return nil
}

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

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		// Statements prepared once per transaction (db.StmtCache): a checklist copies up to MaxItems items.
		cache := db.NewStmtCache(tx)
		defer func() { _ = cache.Close() }()
		return fn(store.New(cache), record)
	})
}
