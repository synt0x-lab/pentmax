// Package jobs is pentmax's background job queue: a MySQL table
// claimed with SELECT ... FOR UPDATE SKIP LOCKED, leases renewed by a
// heartbeat, bounded retries with backoff.
//
// A job is enqueued in the transaction of the change that needs it, so it
// exists exactly when the change committed. Jobs survive restarts: a
// running job whose worker vanished is claimed again when its lease
// expires. Handlers therefore run at least once and must be idempotent.
package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// States of a job.
const (
	StateQueued    = "queued"
	StateRunning   = "running"
	StateSucceeded = "succeeded"
	StateFailed    = "failed"
)

// Error codes the queue itself sets.
const (
	// CodeAbandoned: the worker of the last attempt vanished.
	CodeAbandoned = "abandoned"
	// CodeFailed: a handler error without a code.
	CodeFailed = "failed"
	// CodePanic: the handler panicked.
	CodePanic = "panic"
	// CodeUnknownKind is never stored: workers only claim kinds they know.
)

// Limits.
const (
	// MaxPayloadBytes bounds a payload: references, not content.
	MaxPayloadBytes = 4096
	// MaxResultBytes bounds a result.
	MaxResultBytes = 4096
	// DefaultMaxAttempts applies when EnqueueOptions leave it zero.
	DefaultMaxAttempts = 5
	maxAttemptsLimit   = 100
)

var (
	kindPattern = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
	codePattern = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
)

// EnqueueOptions are optional parameters of Enqueue.
type EnqueueOptions struct {
	// MaxAttempts bounds the attempts (DefaultMaxAttempts when zero).
	MaxAttempts int
	// RunAfter delays the first attempt.
	RunAfter time.Time
}

// Enqueue adds a job of kind with payload (marshalled to JSON). Pass the
// queries of the transaction that makes the change the job belongs to.
func Enqueue(ctx context.Context, q *store.Queries, kind string, payload any, o EnqueueOptions) (id.ID, error) {
	if !kindPattern.MatchString(kind) {
		return id.ID{}, fmt.Errorf("jobs: invalid kind %q", kind)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return id.ID{}, fmt.Errorf("jobs: marshalling payload: %w", err)
	}
	if len(raw) > MaxPayloadBytes {
		return id.ID{}, fmt.Errorf("jobs: payload of %d bytes exceeds %d", len(raw), MaxPayloadBytes)
	}
	attempts := o.MaxAttempts
	if attempts == 0 {
		attempts = DefaultMaxAttempts
	}
	if attempts < 1 || attempts > maxAttemptsLimit {
		return id.ID{}, fmt.Errorf("jobs: max attempts %d out of range", attempts)
	}
	runAfter := o.RunAfter
	if runAfter.IsZero() {
		runAfter = time.Now()
	}
	jid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	if err := q.EnqueueJob(ctx, store.EnqueueJobParams{
		ID: jid, Kind: kind, Payload: raw, MaxAttempts: uint16(attempts), RunAfter: runAfter.UTC(),
	}); err != nil {
		return id.ID{}, fmt.Errorf("jobs: enqueueing: %w", err)
	}
	return jid, nil
}

// DeleteFinished deletes jobs that finished before cutoff, in batches, and
// returns how many.
func DeleteFinished(ctx context.Context, q *store.Queries, cutoff time.Time) (int64, error) {
	var total int64
	for {
		n, err := q.DeleteFinishedJobs(ctx, sql.NullTime{Time: cutoff.UTC(), Valid: true})
		total += n
		if err != nil || n < 1000 {
			return total, err
		}
	}
}

// RunCleanup deletes jobs finished more than retention ago, every interval,
// until ctx ends.
func RunCleanup(ctx context.Context, db *sql.DB, interval, retention time.Duration, log *slog.Logger) {
	q := store.New(db)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		n, err := DeleteFinished(ctx, q, time.Now().Add(-retention))
		switch {
		case err != nil && ctx.Err() == nil:
			log.WarnContext(ctx, "deleting finished jobs failed", slog.String("error", err.Error()))
		case n > 0:
			log.InfoContext(ctx, "finished jobs deleted", slog.Int64("count", n))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// permanent marks an error that retrying cannot fix.
type permanent struct{ err error }

func (p permanent) Error() string { return p.err.Error() }
func (p permanent) Unwrap() error { return p.err }

// Permanent wraps err so that the job fails without further attempts.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanent{err}
}

// IsPermanent reports whether err was wrapped by Permanent.
func IsPermanent(err error) bool {
	var p permanent
	return errors.As(err, &p)
}

// coder is implemented by errors that carry a code to store (e.g.
// render.Error through ErrorCode).
type coder interface{ JobCode() string }

// Coded attaches a code to an error; the code is stored with the job, the
// message never is.
func Coded(code string, err error) error {
	return codedError{code: code, err: err}
}

type codedError struct {
	code string
	err  error
}

func (c codedError) Error() string   { return c.code + ": " + c.err.Error() }
func (c codedError) Unwrap() error   { return c.err }
func (c codedError) JobCode() string { return c.code }

// errorCode returns the code to store for err.
func errorCode(err error) string {
	var c coder
	if errors.As(err, &c) && codePattern.MatchString(c.JobCode()) {
		return c.JobCode()
	}
	return CodeFailed
}
