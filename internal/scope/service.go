package scope

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// MaxItems bounds the scope of one engagement (and the list response).
const MaxItems = 5000

var (
	// ErrNotFound means there is no such engagement or item within the
	// caller's scope.
	ErrNotFound = errors.New("not found")
	// ErrVersionMismatch means the item changed since the caller read it.
	ErrVersionMismatch = errors.New("the scope item was changed in the meantime")
	// ErrDuplicate means the engagement already has this target (in or out
	// of scope).
	ErrDuplicate = errors.New("the target is already in the scope list")
	// ErrScopeFull means the engagement has MaxItems items.
	ErrScopeFull = errors.New("the scope list is full")
)

// ImportError reports the invalid lines of a CSV import; nothing was
// imported.
type ImportError struct{ Rows []RowError }

func (e *ImportError) Error() string { return strconv.Itoa(len(e.Rows)) + " invalid rows" }

// Item is a stored scope item.
type Item struct {
	ID        id.ID
	Type      Type
	Value     string
	Ports     string
	InScope   bool
	Notes     string
	Version   uint32
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Input is a new or changed scope item.
type Input struct {
	Type    string
	Value   string
	Ports   string
	InScope bool
	Notes   string
}

// List is the scope of an engagement with its overlap warnings.
type List struct {
	Items    []Item
	Warnings []Warning
}

// ImportResult is the outcome of a valid import: the normalized rows and
// the warnings of the resulting scope. Applied is false for a dry run.
type ImportResult struct {
	Applied  bool
	Rows     []ImportRow
	Warnings []Warning
}

// Service manages scope items. Every function takes the caller's query
// scope: an engagement outside it does not exist. Changes are
// open to everyone who sees the engagement; they lock the
// engagement, which orders them with each other and with its deletion.
type Service struct {
	q     *store.Queries
	audit audit.Auditor
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
}

// New returns a scope service.
func New(o Options) *Service {
	return &Service{q: store.New(o.DB), audit: o.Audit}
}

// List returns the scope items of an engagement, in scope first, with the
// overlap warnings between them.
func (s *Service) List(ctx context.Context, sc policy.InternalScope, eid id.ID) (List, error) {
	if _, err := s.q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID}); errors.Is(err, sql.ErrNoRows) {
		return List{}, ErrNotFound
	} else if err != nil {
		return List{}, fmt.Errorf("reading engagement: %w", err)
	}
	items, err := list(ctx, s.q, sc, eid)
	if err != nil {
		return List{}, err
	}
	entries := make([]Entry, 0, len(items))
	for _, it := range items {
		entries = append(entries, entryOf(it))
	}
	return List{Items: items, Warnings: Warnings(entries)}, nil
}

// ListItems returns the scope items of an engagement within sc, for other
// services that read the scope in their own transaction or connection.
func ListItems(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) ([]Item, error) {
	return list(ctx, q, sc, eid)
}

func list(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) ([]Item, error) {
	rows, err := q.ListScopeItems(ctx, store.ListScopeItemsParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxItems,
	})
	if err != nil {
		return nil, fmt.Errorf("listing scope items: %w", err)
	}
	out := make([]Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, Item{
			ID: r.ID, Type: Type(r.Kind), Value: r.Target, Ports: r.Ports, InScope: r.InScope, Notes: r.Notes,
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

// entryOf re-parses a stored item for overlap detection. Stored values are
// normalized, so parsing succeeds; an item that no longer parses (after a
// rule change) is treated as free text and never overlaps.
func entryOf(it Item) Entry {
	t, err := Parse(it.Type, it.Value, it.Ports)
	if err != nil {
		t = Target{Type: it.Type, Value: it.Value}
	}
	return Entry{Ref: Ref{ID: it.ID}, Target: t, InScope: it.InScope}
}

// Create adds a scope item to an engagement.
func (s *Service) Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in Input) (Item, error) {
	t, notes, err := normalize(in)
	if err != nil {
		return Item{}, err
	}
	sid, err := id.New()
	if err != nil {
		return Item{}, err
	}
	var out Item
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if n, err := q.CountScopeItems(ctx, eid); err != nil {
			return fmt.Errorf("counting scope items: %w", err)
		} else if n >= MaxItems {
			return ErrScopeFull
		}
		if err := q.CreateScopeItem(ctx, store.CreateScopeItemParams{
			ID: sid, EngagementID: eid, Kind: string(t.Type), Target: t.Value, Ports: t.Ports.String(),
			InScope: in.InScope, Notes: notes, TargetKey: t.Key(),
		}); err != nil {
			return mapDuplicate(err, "creating scope item")
		}
		record(a.Event(audit.ActionScopeCreate, audit.OutcomeSuccess, eid, map[string]string{
			"item_id": sid.String(), "type": string(t.Type), "in_scope": strconv.FormatBool(in.InScope),
		}))
		out, err = get(ctx, q, sc, eid, sid)
		return err
	})
	return out, err
}

// Update replaces a scope item last read at version.
func (s *Service) Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, sid id.ID, version uint32, in Input) (Item, error) {
	t, notes, err := normalize(in)
	if err != nil {
		return Item{}, err
	}
	var out Item
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := lockItem(ctx, q, eid, sid, version)
		if err != nil {
			return err
		}
		var changed []string
		for _, f := range []struct {
			name string
			diff bool
		}{
			{"type", string(t.Type) != before.Kind},
			{"value", t.Value != before.Target},
			{"ports", t.Ports.String() != before.Ports},
			{"in_scope", in.InScope != before.InScope},
			{"notes", notes != before.Notes},
		} {
			if f.diff {
				changed = append(changed, f.name)
			}
		}
		if len(changed) > 0 {
			if err := q.UpdateScopeItem(ctx, store.UpdateScopeItemParams{
				Kind: string(t.Type), Target: t.Value, Ports: t.Ports.String(), InScope: in.InScope, Notes: notes,
				TargetKey: t.Key(), ID: sid, EngagementID: eid,
			}); err != nil {
				return mapDuplicate(err, "updating scope item")
			}
			record(a.Event(audit.ActionScopeUpdate, audit.OutcomeSuccess, eid, map[string]string{
				"item_id": sid.String(), "changed": strings.Join(changed, ","),
			}))
		}
		out, err = get(ctx, q, sc, eid, sid)
		return err
	})
	return out, err
}

// Delete deletes a scope item last read at version.
func (s *Service) Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, sid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := lockItem(ctx, q, eid, sid, version)
		if err != nil {
			return err
		}
		if err := q.DeleteScopeItem(ctx, store.DeleteScopeItemParams{ID: sid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting scope item: %w", err)
		}
		record(a.Event(audit.ActionScopeDelete, audit.OutcomeSuccess, eid, map[string]string{
			"item_id": sid.String(), "type": before.Kind, "in_scope": strconv.FormatBool(before.InScope),
		}))
		return nil
	})
}

// Import adds the items of a CSV file (ParseCSV) to an engagement, all or
// nothing: an invalid line, a target the engagement already has, or too
// many items in total yields an *ImportError and imports nothing. With
// dryRun, a valid file is checked and previewed but not stored.
func (s *Service) Import(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, data string, dryRun bool) (ImportResult, error) {
	rows, rowErrs := ParseCSV(data)
	var out ImportResult
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if rowErrs != nil {
			return &ImportError{Rows: rowErrs}
		}
		warnings, err := checkRows(ctx, q, sc, eid, rows, "file")
		if err != nil {
			return err
		}
		out = ImportResult{Applied: !dryRun, Rows: rows, Warnings: warnings}
		if dryRun {
			return nil
		}
		in, err := insertRows(ctx, q, eid, rows)
		if err != nil {
			return err
		}
		record(a.Event(audit.ActionScopeImport, audit.OutcomeSuccess, eid, map[string]string{
			"added": strconv.Itoa(len(rows)), "in_scope": strconv.Itoa(in), "out_of_scope": strconv.Itoa(len(rows) - in),
		}))
		return nil
	})
	return out, err
}

// AddRows adds valid rows (ParseCSV, ParseInputs) to engagement eid in the
// caller's transaction, all or nothing, like Import: a target the
// engagement already has or too many items in total yields an
// *ImportError (Field "items" for the whole request). The caller must have
// locked the engagement through sc in the same transaction and records the
// audit event. It returns the number of rows in scope.
func AddRows(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, rows []ImportRow) (int, error) {
	if _, err := checkRows(ctx, q, sc, eid, rows, "items"); err != nil {
		return 0, err
	}
	return insertRows(ctx, q, eid, rows)
}

// checkRows refuses rows whose target the engagement has already, or that
// would overfill its scope, and returns the overlap warnings of the result.
// whole names the request in an error of the whole.
func checkRows(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, rows []ImportRow, whole string) ([]Warning, error) {
	existing, err := list(ctx, q, sc, eid)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(existing)+len(rows))
	keys := map[string]bool{}
	for _, it := range existing {
		e := entryOf(it)
		entries = append(entries, e)
		keys[string(e.Target.Key())] = true
	}
	var errs []RowError
	for _, r := range rows {
		if keys[string(r.Target.Key())] {
			errs = append(errs, RowError{Row: r.Row, Field: "value", Reason: ReasonDuplicate})
		}
		entries = append(entries, Entry{Ref: Ref{Row: r.Row}, Target: r.Target, InScope: r.InScope})
	}
	if len(existing)+len(rows) > MaxItems {
		errs = append(errs, RowError{Row: 0, Field: whole, Reason: ReasonScopeFull})
	}
	if len(errs) > 0 {
		return nil, &ImportError{Rows: errs}
	}
	return Warnings(entries), nil
}

func insertRows(ctx context.Context, q *store.Queries, eid id.ID, rows []ImportRow) (int, error) {
	in := 0
	for _, r := range rows {
		sid, err := id.New()
		if err != nil {
			return 0, err
		}
		if err := q.CreateScopeItem(ctx, store.CreateScopeItemParams{
			ID: sid, EngagementID: eid, Kind: string(r.Target.Type), Target: r.Target.Value,
			Ports: r.Target.Ports.String(), InScope: r.InScope, Notes: r.Notes, TargetKey: r.Target.Key(),
		}); err != nil {
			return 0, mapDuplicate(err, "adding scope item")
		}
		if r.InScope {
			in++
		}
	}
	return in, nil
}

// ParseInputs normalizes items given one by one, like the lines of a CSV
// import: Row is the 1-based position, Field "items" names the request as a
// whole. It returns the rows, or an error for every invalid one.
func ParseInputs(inputs []Input) ([]ImportRow, []RowError) {
	switch {
	case len(inputs) == 0:
		return nil, []RowError{{Row: 0, Field: "items", Reason: ReasonEmpty}}
	case len(inputs) > MaxImportRows:
		return nil, []RowError{{Row: 0, Field: "items", Reason: ReasonTooManyRows}}
	}
	var rows []ImportRow
	var errs []RowError
	seen := map[string]bool{}
	for i, in := range inputs {
		t, notes, err := normalize(in)
		if err != nil {
			var fe *FieldError
			errors.As(err, &fe)
			errs = append(errs, RowError{Row: i + 1, Field: fe.Field, Reason: fe.Reason})
			continue
		}
		k := string(t.Key())
		if seen[k] {
			errs = append(errs, RowError{Row: i + 1, Field: "value", Reason: ReasonDuplicate})
			continue
		}
		seen[k] = true
		rows = append(rows, ImportRow{Row: i + 1, Target: t, InScope: in.InScope, Notes: notes})
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return rows, nil
}

func normalize(in Input) (Target, string, error) {
	typ, ok := ParseType(in.Type)
	if !ok {
		return Target{}, "", fieldErr("type", ReasonUnknownType)
	}
	t, err := Parse(typ, in.Value, in.Ports)
	if err != nil {
		return Target{}, "", err
	}
	notes, ok := validate.Text(in.Notes, MaxNotes)
	if !ok {
		return Target{}, "", fieldErr("notes", ReasonInvalid)
	}
	return t, notes, nil
}

// lockEngagement locks an engagement within the scope (shared with the
// engagement service's query).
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

func lockItem(ctx context.Context, q *store.Queries, eid, sid id.ID, version uint32) (store.LockScopeItemRow, error) {
	row, err := q.LockScopeItem(ctx, store.LockScopeItemParams{ID: sid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return row, ErrNotFound
	}
	if err != nil {
		return row, fmt.Errorf("locking scope item: %w", err)
	}
	if row.Version != version {
		return row, ErrVersionMismatch
	}
	return row, nil
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, sid id.ID) (Item, error) {
	r, err := q.GetScopeItem(ctx, store.GetScopeItemParams{ID: sid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Item{}, ErrNotFound
	}
	if err != nil {
		return Item{}, fmt.Errorf("reading scope item: %w", err)
	}
	return Item{
		ID: r.ID, Type: Type(r.Kind), Value: r.Target, Ports: r.Ports, InScope: r.InScope, Notes: r.Notes,
		Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}, nil
}

// mysqlDuplicateKey is ER_DUP_ENTRY. Its message quotes the duplicate
// value, so the driver error is mapped and never logged.
const mysqlDuplicateKey = 1062

func mapDuplicate(err error, op string) error {
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == mysqlDuplicateKey {
		return ErrDuplicate
	}
	return fmt.Errorf("%s: %w", op, err)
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
