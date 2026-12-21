package audit

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/logging"
)

// Log is the database-backed Auditor.
type Log struct {
	db      *sql.DB
	q       *store.Queries
	keys    *Keyring
	log     *slog.Logger
	forward bool
	now     func() time.Time
}

var _ Auditor = (*Log)(nil)

// Options are the dependencies of a Log.
type Options struct {
	// DB is the application pool (INSERT and SELECT on audit_events).
	DB   *sql.DB
	Keys *Keyring
	// Log receives forwarded events (if Forward) and, always, events whose
	// database write failed.
	Log *slog.Logger
	// Forward writes every committed event to Log (config audit.forward).
	Forward bool
	// Now defaults to time.Now.
	Now func() time.Time
}

// New returns a Log. It panics without a database, keyring or logger:
// running without an audit log is a wiring bug, not a configuration choice.
func New(o Options) *Log {
	if o.DB == nil || o.Keys == nil || o.Log == nil {
		panic("audit: New needs a database, a keyring and a logger")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Log{db: o.DB, q: store.New(o.DB), keys: o.Keys, log: o.Log, forward: o.Forward, now: o.Now}
}

// Record writes e in its own transaction. If that fails, the event goes to
// the application log at error level instead, so it is not lost silently,
// and the caller continues.
func (l *Log) Record(ctx context.Context, e Event) {
	e = withTokenSource(ctx, e)
	var recs []Record
	err := l.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		recs, err = l.append(ctx, tx, []Event{e})
		return err
	})
	if err != nil {
		attrs := append(eventAttrs(e), slog.String("error", err.Error()))
		l.log.LogAttrs(ctx, slog.LevelError, "audit write failed; event recorded only in this log", attrs...)
		return
	}
	l.emit(ctx, recs)
}

// Atomic implements Auditor.
func (l *Log) Atomic(ctx context.Context, fn func(tx *sql.Tx, record func(Event)) error) error {
	var recs []Record
	err := l.inTx(ctx, func(tx *sql.Tx) error {
		var pending []Event
		if err := fn(tx, func(e Event) { pending = append(pending, e) }); err != nil {
			return err
		}
		var err error
		if recs, err = l.append(ctx, tx, pending); err != nil {
			return fmt.Errorf("writing audit events: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	l.emit(ctx, recs)
	return nil
}

func (l *Log) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// append chains events after the current head inside tx. The head row lock
// is taken here, i.e. after every lock the caller's change took, and held
// only until the commit.
func (l *Log) append(ctx context.Context, tx *sql.Tx, events []Event) ([]Record, error) {
	if len(events) == 0 {
		return nil, nil
	}
	at := l.now()
	requestID := logging.RequestID(ctx)
	recs := make([]Record, 0, len(events))
	for _, e := range events {
		r, err := newRecord(withTokenSource(ctx, e), at, requestID)
		if err != nil {
			return nil, err
		}
		recs = append(recs, r)
	}

	q := l.q.WithTx(tx)
	head, err := q.LockAuditChainHead(ctx)
	if err != nil {
		return nil, fmt.Errorf("locking chain head: %w", err)
	}
	seq, prev := head.Seq, head.Hash
	for i := range recs {
		r := &recs[i]
		l.keys.seal(r, seq, prev)
		if err := q.InsertAuditEvent(ctx, store.InsertAuditEventParams{
			Seq: r.Seq, OccurredAt: r.OccurredAt, Action: r.Action, Outcome: r.Outcome, Source: r.Source,
			ActorID: id.Optional(r.ActorID), TargetID: id.Optional(r.TargetID),
			ClientIp: r.ClientIP, RequestID: r.RequestID, Details: r.Details,
			KeyID: r.KeyID, PrevHash: r.PrevHash, Hash: r.Hash,
		}); err != nil {
			return nil, fmt.Errorf("inserting event %d: %w", r.Seq, err)
		}
		seq, prev = r.Seq, r.Hash
	}
	if err := q.SetAuditChainHead(ctx, store.SetAuditChainHeadParams{Seq: seq, Hash: prev}); err != nil {
		return nil, fmt.Errorf("moving chain head: %w", err)
	}
	return recs, nil
}

// emit forwards committed records to the application log.
func (l *Log) emit(ctx context.Context, recs []Record) {
	if !l.forward {
		return
	}
	for _, r := range recs {
		e := Event{
			Action: r.Action, Outcome: r.Outcome, Source: r.Source, ActorID: r.ActorID,
			TargetID: r.TargetID, ClientIP: r.ClientIP, Details: r.DetailsMap(),
		}
		attrs := append(eventAttrs(e),
			slog.Uint64("seq", r.Seq),
			slog.String("key_id", r.KeyID),
			slog.String("hash", hex.EncodeToString(r.Hash)),
		)
		// The request ID is added from ctx by the logging handler.
		l.log.LogAttrs(ctx, slog.LevelInfo, "audit event", attrs...)
	}
}

func eventAttrs(e Event) []slog.Attr {
	source := e.Source
	if source == "" {
		source = SourceHTTP
	}
	attrs := []slog.Attr{
		slog.Bool("audit", true),
		slog.String("action", e.Action),
		slog.String("outcome", e.Outcome),
		slog.String("source", source),
		slog.String("client_ip", e.ClientIP),
	}
	if !e.ActorID.IsZero() {
		attrs = append(attrs, slog.String("actor_id", e.ActorID.String()))
	}
	if !e.TargetID.IsZero() {
		attrs = append(attrs, slog.String("target_id", e.TargetID.String()))
	}
	if len(e.Details) > 0 {
		details := make([]any, 0, len(e.Details))
		for _, k := range slices.Sorted(maps.Keys(e.Details)) {
			details = append(details, slog.String(k, e.Details[k]))
		}
		attrs = append(attrs, slog.Group("details", details...))
	}
	return attrs
}

// ReadRecords returns up to limit records with seq > after, in order.
func ReadRecords(ctx context.Context, db store.DBTX, after uint64, limit int32) ([]Record, error) {
	rows, err := store.New(db).ListAuditEventsAfter(ctx, store.ListAuditEventsAfterParams{Seq: after, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("reading audit events: %w", err)
	}
	out := make([]Record, 0, len(rows))
	for _, r := range rows {
		rec := Record{
			Seq: r.Seq, OccurredAt: r.OccurredAt.UTC(), Action: r.Action, Outcome: r.Outcome, Source: r.Source,
			ClientIP: r.ClientIp, RequestID: r.RequestID,
			Details: r.Details, KeyID: r.KeyID, PrevHash: r.PrevHash, Hash: r.Hash,
		}
		var okActor, okTarget bool
		rec.ActorID, okActor = storedID(r.ActorHex)
		rec.TargetID, okTarget = storedID(r.TargetHex)
		switch {
		case !okActor:
			rec.invalid = "actor_id is not a valid identifier: the event was altered"
		case !okTarget:
			rec.invalid = "target_id is not a valid identifier: the event was altered"
		}
		out = append(out, rec)
	}
	return out, nil
}

// storedID decodes a user reference read as hex ("" for NULL). The writer
// only stores valid identifiers, so anything else is evidence of tampering.
func storedID(h string) (id.ID, bool) {
	if h == "" {
		return id.ID{}, true
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return id.ID{}, false
	}
	v, err := id.FromBytes(b)
	if err != nil || v.IsZero() {
		return id.ID{}, false
	}
	return v, true
}

// errNoHead means the chain head row is missing (migration not applied or
// the row was removed by an account that bypassed the trigger).
var errNoHead = errors.New("audit chain head is missing")
