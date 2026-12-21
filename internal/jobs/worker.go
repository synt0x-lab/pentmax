package jobs

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// Claimed is a job handed to a handler.
type Claimed struct {
	ID      id.ID
	Kind    string
	Payload json.RawMessage
	// Attempt counts from 1; MaxAttempts is the last one.
	Attempt     int
	MaxAttempts int
}

// Handler runs one attempt of a job. It returns a result (marshalled to
// JSON, at most MaxResultBytes, nil for none) or an error: Permanent errors
// fail the job, others are retried with backoff until MaxAttempts. The
// context ends when the worker shuts down or loses the job's lease.
type Handler func(ctx context.Context, j Claimed) (result any, err error)

// Options configure a Worker.
type Options struct {
	// Concurrency is the number of jobs run at the same time (default 1).
	Concurrency int
	// Lease is how long a claim lasts without renewal (default 1 minute);
	// it is renewed every Lease/3 while the handler runs.
	Lease time.Duration
	// Poll is the pause after finding no job (default 2 seconds).
	Poll time.Duration
	// Backoff returns the delay before attempt+1 after attempt failed
	// (default: 15 s doubled per attempt, at most 15 minutes).
	Backoff func(attempt int) time.Duration
	Log     *slog.Logger
	// Now is the clock (tests).
	Now func() time.Time
}

// Worker claims and runs jobs of the kinds it has handlers for.
type Worker struct {
	db       *sql.DB
	q        *store.Queries
	o        Options
	name     string
	mu       sync.Mutex
	handlers map[string]Handler
}

// NewWorker returns a worker; register handlers before Run.
func NewWorker(db *sql.DB, o Options) *Worker {
	if o.Concurrency < 1 {
		o.Concurrency = 1
	}
	if o.Lease <= 0 {
		o.Lease = time.Minute
	}
	if o.Poll <= 0 {
		o.Poll = 2 * time.Second
	}
	if o.Backoff == nil {
		o.Backoff = DefaultBackoff
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Worker{db: db, q: store.New(db), o: o, name: workerName(), handlers: map[string]Handler{}}
}

// DefaultBackoff is 15 s doubled per failed attempt, at most 15 minutes.
func DefaultBackoff(attempt int) time.Duration {
	d := 15 * time.Second
	for i := 1; i < attempt && d < 15*time.Minute; i++ {
		d *= 2
	}
	return min(d, 15*time.Minute)
}

// workerName identifies this process in the jobs table: host name and a
// random suffix, so that two processes on one host differ.
func workerName() string {
	host, _ := os.Hostname()
	if len(host) > 40 {
		host = host[:40]
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return host + "-" + hex.EncodeToString(b)
}

// Handle registers the handler of kind.
func (w *Worker) Handle(kind string, h Handler) {
	if !kindPattern.MatchString(kind) {
		panic(fmt.Sprintf("jobs: invalid kind %q", kind))
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.handlers[kind] = h
}

func (w *Worker) kinds() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Sorted(maps.Keys(w.handlers))
}

func (w *Worker) handler(kind string) Handler {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.handlers[kind]
}

// Run runs jobs until ctx ends, then waits for the running ones: their
// handlers see a cancelled context, and an attempt cut short this way goes
// back to the queue without counting.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := range w.o.Concurrency {
		name := fmt.Sprintf("%s-%d", w.name, i)
		wg.Go(func() { w.loop(ctx, name) })
	}
	wg.Wait()
}

func (w *Worker) loop(ctx context.Context, name string) {
	for ctx.Err() == nil {
		progressed, err := w.RunOne(ctx, name)
		if err != nil && ctx.Err() == nil {
			w.o.Log.WarnContext(ctx, "job queue error", slog.String("error", err.Error()))
		}
		if progressed && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(w.o.Poll):
		}
	}
}

// RunOne claims one job as worker name and runs it. It reports whether
// anything happened (a job ran or was abandoned).
func (w *Worker) RunOne(ctx context.Context, name string) (bool, error) {
	j, progressed, err := w.claim(ctx, name)
	if err != nil || j == nil {
		return progressed, err
	}
	w.run(ctx, name, *j)
	return true, nil
}

// claim takes the next job: first one whose lease expired (its worker
// vanished), then a due queued one. A job whose expired attempt was its
// last is failed as abandoned instead.
func (w *Worker) claim(ctx context.Context, name string) (*Claimed, bool, error) {
	kinds := w.kinds()
	if len(kinds) == 0 {
		return nil, false, nil
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()
	q := w.q.WithTx(tx)
	now := w.o.Now().UTC()
	for _, kind := range kinds {
		row, err := q.NextExpiredJob(ctx, store.NextExpiredJobParams{Kind: kind, LeaseUntil: sql.NullTime{Time: now, Valid: true}})
		if err == nil {
			if row.Attempts >= row.MaxAttempts {
				if err := q.AbandonJob(ctx, store.AbandonJobParams{FinishedAt: sql.NullTime{Time: now, Valid: true}, ID: row.ID}); err != nil {
					return nil, false, err
				}
				w.o.Log.WarnContext(ctx, "job abandoned", slog.String("job_id", row.ID.String()),
					slog.String("kind", kind), slog.Int("attempts", int(row.Attempts)))
				return nil, true, tx.Commit()
			}
			return w.start(ctx, q, tx, name, now, Claimed{
				ID: row.ID, Kind: row.Kind, Payload: row.Payload,
				Attempt: int(row.Attempts) + 1, MaxAttempts: int(row.MaxAttempts),
			})
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, err
		}
		qr, err := q.NextQueuedJob(ctx, store.NextQueuedJobParams{Kind: kind, RunAfter: now})
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		return w.start(ctx, q, tx, name, now, Claimed{
			ID: qr.ID, Kind: qr.Kind, Payload: qr.Payload,
			Attempt: int(qr.Attempts) + 1, MaxAttempts: int(qr.MaxAttempts),
		})
	}
	return nil, false, nil
}

func (w *Worker) start(ctx context.Context, q *store.Queries, tx *sql.Tx, name string, now time.Time, j Claimed) (*Claimed, bool, error) {
	if err := q.StartJob(ctx, store.StartJobParams{
		LeaseUntil: sql.NullTime{Time: now.Add(w.o.Lease), Valid: true}, Worker: name, ID: j.ID,
	}); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return &j, true, nil
}

// errLeaseLost cancels a handler whose job was taken over.
var errLeaseLost = errors.New("jobs: lease lost")

func (w *Worker) run(ctx context.Context, name string, j Claimed) {
	log := w.o.Log.With(slog.String("job_id", j.ID.String()), slog.String("kind", j.Kind), slog.Int("attempt", j.Attempt))
	hctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := make(chan struct{})
	var hb sync.WaitGroup
	hb.Go(func() { w.heartbeat(hctx, cancel, stop, name, j) })

	start := time.Now()
	result, err := w.call(hctx, j)
	close(stop)
	hb.Wait()

	// The outcome is recorded even while shutting down.
	fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer fcancel()
	now := w.o.Now().UTC()
	finished := sql.NullTime{Time: now, Valid: true}
	attempt := uint16(j.Attempt) //nolint:gosec // G115: at most maxAttemptsLimit
	attrs := []any{slog.Duration("duration", time.Since(start))}
	var n int64
	var uerr error
	switch {
	case errors.Is(context.Cause(hctx), errLeaseLost):
		log.WarnContext(fctx, "job lease lost, result discarded", attrs...)
		return
	case err == nil:
		raw, merr := marshalResult(result)
		if merr != nil {
			n, uerr = w.q.FailJob(fctx, store.FailJobParams{ErrorCode: "result_invalid", FinishedAt: finished, ID: j.ID, Worker: name, Attempts: attempt})
			log.ErrorContext(fctx, "job result invalid", append(attrs, slog.String("error", merr.Error()))...)
			break
		}
		n, uerr = w.q.SucceedJob(fctx, store.SucceedJobParams{Result: raw, FinishedAt: finished, ID: j.ID, Worker: name, Attempts: attempt})
		log.InfoContext(fctx, "job succeeded", attrs...)
	case ctx.Err() != nil:
		// Shutdown: back to the queue, the attempt does not count.
		n, uerr = w.q.RetryJob(fctx, store.RetryJobParams{ErrorCode: "", RunAfter: now, GiveBack: 1, ID: j.ID, Worker: name, Attempt: attempt})
		log.InfoContext(fctx, "job interrupted by shutdown, requeued", attrs...)
	case IsPermanent(err) || j.Attempt >= j.MaxAttempts:
		code := errorCode(err)
		n, uerr = w.q.FailJob(fctx, store.FailJobParams{ErrorCode: code, FinishedAt: finished, ID: j.ID, Worker: name, Attempts: attempt})
		// The code only: messages can quote content.
		log.WarnContext(fctx, "job failed", append(attrs, slog.String("code", code), slog.Bool("permanent", IsPermanent(err)))...)
	default:
		code := errorCode(err)
		next := now.Add(w.o.Backoff(j.Attempt))
		n, uerr = w.q.RetryJob(fctx, store.RetryJobParams{ErrorCode: code, RunAfter: next, GiveBack: 0, ID: j.ID, Worker: name, Attempt: attempt})
		log.InfoContext(fctx, "job will be retried", append(attrs, slog.String("code", code), slog.Time("run_after", next))...)
	}
	switch {
	case uerr != nil:
		log.ErrorContext(fctx, "recording job outcome failed; the lease will expire and the job run again",
			slog.String("error", uerr.Error()))
	case n == 0:
		log.WarnContext(fctx, "job was taken over before its outcome was recorded")
	}
}

// call runs the handler; a panic fails the job.
func (w *Worker) call(ctx context.Context, j Claimed) (result any, err error) {
	h := w.handler(j.Kind)
	if h == nil {
		return nil, Permanent(Coded("unknown_kind", errors.New("no handler")))
	}
	defer func() {
		if r := recover(); r != nil {
			result, err = nil, Permanent(Coded(CodePanic, fmt.Errorf("handler panicked: %v", r)))
		}
	}()
	return h(ctx, j)
}

// heartbeat renews the lease every Lease/3 until stop closes. It cancels
// the handler when the job was taken over (fencing found no row) or the
// lease ran out without a successful renewal.
func (w *Worker) heartbeat(ctx context.Context, cancel context.CancelCauseFunc, stop <-chan struct{}, name string, j Claimed) {
	every := w.o.Lease / 3
	leaseUntil := w.o.Now().Add(w.o.Lease)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := w.o.Now()
		n, err := w.q.RenewJobLease(ctx, store.RenewJobLeaseParams{
			LeaseUntil: sql.NullTime{Time: now.Add(w.o.Lease).UTC(), Valid: true}, ID: j.ID, Worker: name,
			Attempts: uint16(j.Attempt), //nolint:gosec // G115: at most maxAttemptsLimit
		})
		switch {
		case err == nil && n == 1:
			leaseUntil = now.Add(w.o.Lease)
		case err == nil:
			cancel(errLeaseLost)
			return
		case now.After(leaseUntil):
			cancel(errLeaseLost)
			return
		}
	}
}

func marshalResult(v any) (json.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxResultBytes {
		return nil, fmt.Errorf("result of %d bytes exceeds %d", len(raw), MaxResultBytes)
	}
	return raw, nil
}
