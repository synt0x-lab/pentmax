package toolimport

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// Limits of stored imports.
const (
	// TTL is how long an import waits to be applied or discarded.
	TTL = 24 * time.Hour
	// MaxPending bounds the imports an engagement keeps at a time.
	MaxPending = 5
	// MaxContentBytes is what the content column holds (MEDIUMTEXT).
	MaxContentBytes = 1<<24 - 1
	// slotWait is how long a request waits for the import slot.
	slotWait = 10 * time.Second
)

// Reasons of a refused selection (SelectionError.Reason). The scope
// reasons (scope.ReasonDuplicate, scope.ReasonScopeFull) are used too.
const (
	ReasonRequired      = "required"
	ReasonInvalid       = "invalid"
	ReasonDuplicate     = "duplicate"
	ReasonNotImportable = "not_importable"
)

var (
	// ErrNotFound means there is no such engagement or import within the
	// caller's scope, or the import expired.
	ErrNotFound = errors.New("import not found")
	// ErrBusy means another import holds the slot.
	ErrBusy = errors.New("another import is being processed")
	// ErrTooMany means the engagement has MaxPending imports.
	ErrTooMany = errors.New("the engagement has too many pending imports")
)

// SelectionError refuses an apply request: Field is a field of the request
// ("findings[2]", "hosts[0]", "findings", "hosts").
type SelectionError struct{ Field, Reason string }

func (e *SelectionError) Error() string { return "selection " + e.Field + ": " + e.Reason }

// ErrFilename refuses the name of an uploaded file.
var ErrFilename = errors.New("invalid file name")

// Ref names a user.
type Ref struct {
	ID   id.ID
	Name string
}

// Summary is an import in a list.
type Summary struct {
	ID        id.ID
	Tool      Tool
	Filename  string
	Findings  int
	Hosts     int
	CreatedBy Ref
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Preview is an import with what applying it would do now: every proposal
// with its relation to the engagement's current scope and findings.
type Preview struct {
	Summary
	Findings      []FindingPreview
	Hosts         []HostPreview
	SkippedAssets int
}

// FindingPreview is a proposed finding without its texts.
type FindingPreview struct {
	Title, Severity, CVSS, Confidence string
	Assets                            []AssetPreview
	ExtraAssets                       int
	Problem                           *Problem
	// Existing: a finding of the engagement was imported from the same
	// tool issue.
	Existing bool
	// Selected is the proposed default: importable, not existing, low or
	// more severe, and not a tentative Burp issue.
	Selected bool
}

// AssetPreview is an affected asset and its coverage by the current scope
// (scope.CoverageIn, CoverageOut, CoverageNone).
type AssetPreview struct {
	Asset
	Coverage string
}

// HostPreview is a scope suggestion and its relation to the current scope.
type HostPreview struct {
	Host
	Coverage string
	// Exists: the scope already lists this target.
	Exists bool
}

// HostChoice adds suggestion Index to the scope, in or out of scope.
type HostChoice struct {
	Index   int
	InScope bool
}

// Selection is what to apply of an import.
type Selection struct {
	Findings    []int
	Hosts       []HostChoice
	Acknowledge []string
	Reason      string
}

// Applied is the outcome of an applied import.
type Applied struct {
	FindingIDs      []id.ID
	ScopeItemsAdded int
}

// Service stores, shows and applies imports through the query scope:
// admins and the engagement's team.
type Service struct {
	q        *store.Queries
	audit    audit.Auditor
	findings *findings.Service
	maxBytes int64
	slot     chan struct{}
	now      func() time.Time
	log      *slog.Logger
}

// Options are the dependencies of a Service.
type Options struct {
	DB       *sql.DB
	Audit    audit.Auditor
	Findings *findings.Service
	// MaxBytes is imports.max_bytes.
	MaxBytes int64
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time
	Log *slog.Logger
}

// New returns an import service.
func New(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{
		q: store.New(o.DB), audit: o.Audit, findings: o.Findings, maxBytes: o.MaxBytes,
		slot: make(chan struct{}, 1), now: now, log: log,
	}
}

// MaxBytes is the largest file an import accepts.
func (s *Service) MaxBytes() int64 { return s.maxBytes }

// acquire waits for the import slot: one import is read, shown or applied
// at a time, so their memory is bounded (PeakBytes).
func (s *Service) acquire(ctx context.Context) (func(), error) {
	t := time.NewTimer(slotWait)
	defer t.Stop()
	select {
	case s.slot <- struct{}{}:
		return func() { <-s.slot }, nil
	case <-t.C:
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Create reads an uploaded file and stores what it yields as an import of
// engagement eid. The file is not kept.
func (s *Service) Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, filename string,
	body io.Reader,
) (Preview, error) {
	name, ok := attachments.CleanFilename(filename)
	if !ok {
		return Preview{}, ErrFilename
	}
	// A foreign engagement is not found, whatever the file holds.
	if err := s.checkEngagement(ctx, sc, eid); err != nil {
		return Preview{}, err
	}
	release, err := s.acquire(ctx)
	if err != nil {
		return Preview{}, err
	}
	defer release()
	res, err := Parse(body, s.maxBytes)
	if err != nil {
		return Preview{}, err
	}
	problems := 0
	for i := range res.Findings {
		f := &res.Findings[i]
		if f.Problem == nil {
			if _, err := findings.Prepare(ctx, sc.UserID, input(*f), f.Key); err != nil {
				var fe *findings.FieldError
				if !errors.As(err, &fe) {
					return Preview{}, err
				}
				f.Problem = &Problem{Field: fe.Field, Reason: fe.Reason}
			}
		}
		if f.Problem != nil {
			problems++
		}
	}
	content, err := json.Marshal(res)
	if err != nil {
		return Preview{}, err
	}
	if len(content) > MaxContentBytes {
		return Preview{}, &FileError{Reason: ReasonTooMuchText}
	}
	iid, err := id.New()
	if err != nil {
		return Preview{}, err
	}
	now := s.now().UTC()
	sum := Summary{
		ID: iid, Tool: res.Tool, Filename: name, Findings: len(res.Findings), Hosts: len(res.Hosts),
		CreatedBy: Ref{ID: a.UserID}, CreatedAt: now, ExpiresAt: now.Add(TTL),
	}
	var out Preview
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if n, err := q.CountToolImports(ctx, eid); err != nil {
			return fmt.Errorf("counting imports: %w", err)
		} else if n >= MaxPending {
			return ErrTooMany
		}
		if err := q.CreateToolImport(ctx, store.CreateToolImportParams{
			ID: iid, EngagementID: eid, Tool: store.ToolImportsTool(res.Tool), Filename: name,
			FindingCount: uint16(len(res.Findings)), HostCount: uint16(len(res.Hosts)), //nolint:gosec // G115: ≤ MaxFindings, MaxHosts.
			Content: string(content), CreatedBy: a.UserID, CreatedAt: now, ExpiresAt: sum.ExpiresAt,
		}); err != nil {
			return fmt.Errorf("storing import: %w", err)
		}
		u, err := q.GetUser(ctx, a.UserID)
		if err != nil {
			return fmt.Errorf("reading user: %w", err)
		}
		sum.CreatedBy.Name = u.DisplayName
		record(a.Event(audit.ActionImportCreate, audit.OutcomeSuccess, eid, map[string]string{
			"import_id": iid.String(), "tool": string(res.Tool), "findings": strconv.Itoa(len(res.Findings)),
			"hosts": strconv.Itoa(len(res.Hosts)), "not_importable": strconv.Itoa(problems),
		}))
		out, err = s.preview(ctx, q, sc, eid, sum, res)
		return err
	})
	return out, err
}

// input is the finding a proposal makes.
func input(f Finding) findings.Input {
	in := findings.Input{
		Title: f.Title, CVSS: f.CVSS, Description: f.Description, Impact: f.Impact,
		Recommendation: f.Recommendation, References: f.References,
	}
	if f.CVSS == "" {
		in.Severity = f.Severity
	}
	for _, a := range f.Assets {
		in.Assets = append(in.Assets, findings.AssetInput{Type: a.Type, Value: a.Value, Ports: a.Ports})
	}
	return in
}

// List returns the pending imports of an engagement, oldest first.
func (s *Service) List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Summary, error) {
	if err := s.checkEngagement(ctx, sc, eid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListToolImports(ctx, store.ListToolImportsParams{
		EngagementID: eid, Now: s.now().UTC(), ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if err != nil {
		return nil, fmt.Errorf("listing imports: %w", err)
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		out = append(out, Summary{
			ID: r.ID, Tool: Tool(r.Tool), Filename: r.Filename, Findings: int(r.FindingCount), Hosts: int(r.HostCount),
			CreatedBy: Ref{ID: r.CreatedBy, Name: r.CreatorName}, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		})
	}
	return out, nil
}

// Get returns an import with its proposals against the current scope.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, eid, iid id.ID) (Preview, error) {
	release, err := s.acquire(ctx)
	if err != nil {
		return Preview{}, err
	}
	defer release()
	sum, res, err := s.read(ctx, sc, eid, iid)
	if err != nil {
		return Preview{}, err
	}
	return s.preview(ctx, s.q, sc, eid, sum, res)
}

// read loads an unexpired import within sc.
func (s *Service) read(ctx context.Context, sc policy.InternalScope, eid, iid id.ID) (Summary, Result, error) {
	r, err := s.q.GetToolImport(ctx, store.GetToolImportParams{
		ID: iid, EngagementID: eid, Now: s.now().UTC(), ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Summary{}, Result{}, ErrNotFound
	}
	if err != nil {
		return Summary{}, Result{}, fmt.Errorf("reading import: %w", err)
	}
	var res Result
	if err := json.Unmarshal([]byte(r.Content), &res); err != nil {
		return Summary{}, Result{}, fmt.Errorf("stored import does not decode: %w", err)
	}
	sum := Summary{
		ID: r.ID, Tool: Tool(r.Tool), Filename: r.Filename, Findings: int(r.FindingCount), Hosts: int(r.HostCount),
		CreatedBy: Ref{ID: r.CreatedBy, Name: r.CreatorName}, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
	}
	return sum, res, nil
}

// preview relates the proposals of res to the engagement's scope and
// findings as q sees them.
func (s *Service) preview(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, sum Summary, res Result) (Preview, error) {
	entries, keys, err := scopeOf(ctx, q, sc, eid)
	if err != nil {
		return Preview{}, err
	}
	existing, err := findings.ImportKeys(ctx, q, sc, eid)
	if err != nil {
		return Preview{}, err
	}
	out := Preview{
		Summary: sum, Findings: make([]FindingPreview, 0, len(res.Findings)), Hosts: make([]HostPreview, 0, len(res.Hosts)),
		SkippedAssets: res.SkippedAssets,
	}
	for _, f := range res.Findings {
		p := FindingPreview{
			Title: f.Title, Severity: f.Severity, CVSS: f.CVSS, Confidence: f.Confidence, ExtraAssets: f.ExtraAssets,
			Problem: f.Problem, Existing: existing[f.Key], Assets: make([]AssetPreview, 0, len(f.Assets)),
		}
		for _, a := range f.Assets {
			p.Assets = append(p.Assets, AssetPreview{Asset: a, Coverage: coverage(a.Type, a.Value, a.Ports, entries)})
		}
		p.Selected = p.Problem == nil && !p.Existing && f.Severity != "info" && f.Confidence != "tentative"
		out.Findings = append(out.Findings, p)
	}
	for _, h := range res.Hosts {
		hp := HostPreview{Host: h, Coverage: coverage(h.Type, h.Value, h.Ports, entries)}
		if t, err := scope.Parse(scope.Type(h.Type), h.Value, h.Ports); err == nil {
			hp.Exists = keys[string(t.Key())]
		}
		out.Hosts = append(out.Hosts, hp)
	}
	return out, nil
}

// scopeOf reads the engagement's scope: the entries for coverage and the
// keys of the listed targets.
func scopeOf(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) ([]scope.Entry, map[string]bool, error) {
	items, err := scope.ListItems(ctx, q, sc, eid)
	if err != nil {
		return nil, nil, err
	}
	entries := make([]scope.Entry, 0, len(items))
	keys := make(map[string]bool, len(items))
	for _, it := range items {
		t, err := scope.Parse(it.Type, it.Value, it.Ports)
		if err != nil {
			return nil, nil, fmt.Errorf("stored scope item does not parse: %w", err)
		}
		entries = append(entries, scope.Entry{Target: t, InScope: it.InScope})
		keys[string(t.Key())] = true
	}
	return entries, keys, nil
}

func coverage(typ, value, ports string, entries []scope.Entry) string {
	t, err := scope.Parse(scope.Type(typ), value, ports)
	if err != nil {
		return scope.CoverageNone
	}
	return scope.Coverage(t, entries)
}

// Discard deletes a pending import, also of a closed engagement.
func (s *Service) Discard(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, iid id.ID) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagementAnyState(ctx, q, sc, eid); err != nil {
			return err
		}
		if err := s.lockImport(ctx, q, eid, iid); err != nil {
			return err
		}
		if err := q.DeleteToolImport(ctx, store.DeleteToolImportParams{ID: iid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting import: %w", err)
		}
		record(a.Event(audit.ActionImportDiscard, audit.OutcomeSuccess, eid, map[string]string{"import_id": iid.String()}))
		return nil
	})
}

// lockImport locks a pending import; an expired one counts as gone.
func (s *Service) lockImport(ctx context.Context, q *store.Queries, eid, iid id.ID) error {
	r, err := q.LockToolImport(ctx, store.LockToolImportParams{ID: iid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking import: %w", err)
	}
	if !r.ExpiresAt.After(s.now().UTC()) {
		return ErrNotFound
	}
	return nil
}

// Apply adds the selected suggestions to the scope and creates the
// selected findings, all or nothing, and deletes the import. Hosts are
// added first, so they cover the findings' assets. The scope warnings of
// the findings are acknowledged as a whole (findings.CreateImported).
func (s *Service) Apply(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, iid id.ID, sel Selection) (Applied, error) {
	release, err := s.acquire(ctx)
	if err != nil {
		return Applied{}, err
	}
	defer release()
	_, res, err := s.read(ctx, sc, eid, iid)
	if err != nil {
		return Applied{}, err
	}
	prepared, rows, err := s.selection(ctx, sc, res, sel)
	if err != nil {
		return Applied{}, err
	}
	var out Applied
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if err := s.lockImport(ctx, q, eid, iid); err != nil {
			return err
		}
		in := 0
		if len(rows) > 0 {
			if in, err = scope.AddRows(ctx, q, sc, eid, rows); err != nil {
				return hostError(err)
			}
		}
		ids, err := s.findings.CreateImported(ctx, q, record, sc, a, eid, iid, prepared, sel.Acknowledge, sel.Reason)
		if err != nil {
			return err
		}
		if err := q.DeleteToolImport(ctx, store.DeleteToolImportParams{ID: iid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting import: %w", err)
		}
		record(a.Event(audit.ActionImportApply, audit.OutcomeSuccess, eid, map[string]string{
			"import_id": iid.String(), "tool": string(res.Tool), "findings_created": strconv.Itoa(len(ids)),
			"scope_items_added": strconv.Itoa(len(rows)), "in_scope": strconv.Itoa(in),
			"out_of_scope": strconv.Itoa(len(rows) - in),
		}))
		out = Applied{FindingIDs: ids, ScopeItemsAdded: len(rows)}
		return nil
	})
	return out, err
}

// selection checks a selection against the import and prepares it.
func (s *Service) selection(ctx context.Context, sc policy.InternalScope, res Result, sel Selection) ([]findings.Prepared, []scope.ImportRow, error) {
	if len(sel.Findings) == 0 && len(sel.Hosts) == 0 {
		return nil, nil, &SelectionError{Field: "findings", Reason: ReasonRequired}
	}
	seen := map[int]bool{}
	prepared := make([]findings.Prepared, 0, len(sel.Findings))
	for k, i := range sel.Findings {
		field := "findings[" + strconv.Itoa(k) + "]"
		switch {
		case i < 0 || i >= len(res.Findings):
			return nil, nil, &SelectionError{Field: field, Reason: ReasonInvalid}
		case seen[i]:
			return nil, nil, &SelectionError{Field: field, Reason: ReasonDuplicate}
		case res.Findings[i].Problem != nil:
			return nil, nil, &SelectionError{Field: field, Reason: ReasonNotImportable}
		}
		seen[i] = true
		p, err := findings.Prepare(ctx, sc.UserID, input(res.Findings[i]), res.Findings[i].Key)
		if err != nil {
			var fe *findings.FieldError
			if errors.As(err, &fe) {
				return nil, nil, &SelectionError{Field: field, Reason: ReasonNotImportable}
			}
			return nil, nil, err
		}
		prepared = append(prepared, p)
	}
	clear(seen)
	rows := make([]scope.ImportRow, 0, len(sel.Hosts))
	for k, h := range sel.Hosts {
		field := "hosts[" + strconv.Itoa(k) + "]"
		switch {
		case h.Index < 0 || h.Index >= len(res.Hosts):
			return nil, nil, &SelectionError{Field: field, Reason: ReasonInvalid}
		case seen[h.Index]:
			return nil, nil, &SelectionError{Field: field, Reason: ReasonDuplicate}
		}
		seen[h.Index] = true
		host := res.Hosts[h.Index]
		t, err := scope.Parse(scope.Type(host.Type), host.Value, host.Ports)
		if err != nil {
			return nil, nil, &SelectionError{Field: field, Reason: ReasonInvalid}
		}
		rows = append(rows, scope.ImportRow{
			Row: k + 1, Target: t, InScope: h.InScope, Notes: "Suggested by a " + toolName(res.Tool) + " import.",
		})
	}
	return prepared, rows, nil
}

// hostError names the selected host of a refused scope addition.
func hostError(err error) error {
	var ie *scope.ImportError
	if !errors.As(err, &ie) || len(ie.Rows) == 0 {
		return err
	}
	r := ie.Rows[0]
	if r.Row == 0 {
		return &SelectionError{Field: "hosts", Reason: r.Reason}
	}
	return &SelectionError{Field: "hosts[" + strconv.Itoa(r.Row-1) + "]", Reason: r.Reason}
}

func toolName(t Tool) string {
	switch t {
	case ToolBurp:
		return "Burp Suite"
	case ToolNessus:
		return "Nessus"
	case ToolNmap:
		return "Nmap"
	default:
		return string(t)
	}
}

// DeleteExpired deletes expired imports of every engagement.
func (s *Service) DeleteExpired(ctx context.Context) (int64, error) {
	var total int64
	for {
		n, err := s.q.DeleteExpiredToolImports(ctx, s.now().UTC())
		if err != nil {
			return total, fmt.Errorf("deleting expired imports: %w", err)
		}
		total += n
		if n < 100 {
			return total, nil
		}
	}
}

// RunCleanup deletes expired imports every interval until ctx ends.
func (s *Service) RunCleanup(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := s.DeleteExpired(ctx)
			switch {
			case err != nil && ctx.Err() == nil:
				s.log.WarnContext(ctx, "import cleanup failed", slog.String("error", err.Error()))
			case n > 0:
				s.log.DebugContext(ctx, "expired imports deleted", slog.Int64("count", n))
			}
		}
	}
}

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

// lockEngagementAnyState locks an engagement in any state but purged:
// discarding an import changes no content of a closed engagement.
func lockEngagementAnyState(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) error {
	_, err := q.LockEngagement(ctx, store.LockEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking engagement: %w", err)
	}
	return nil
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		// Statements prepared once per transaction (db.StmtCache):
		// imports and copies run the same statements many times.
		cache := db.NewStmtCache(tx)
		defer func() { _ = cache.Close() }()
		return fn(store.New(cache), record)
	})
}
