//go:build integration

package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

const kind = "test.job"

type payload struct {
	N int `json:"n"`
}

func enqueue(t *testing.T, db *sql.DB, n int, o EnqueueOptions) id.ID {
	t.Helper()
	jid, err := Enqueue(context.Background(), store.New(db), kind, payload{N: n}, o)
	if err != nil {
		t.Fatal(err)
	}
	return jid
}

func get(t *testing.T, db *sql.DB, jid id.ID) job {
	t.Helper()
	j, err := getJob(context.Background(), db, jid)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// clock is a settable clock for workers.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Now()} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestSucceeds(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	jid := enqueue(t, db, 7, EnqueueOptions{})
	w := NewWorker(db, Options{})
	var got Claimed
	w.Handle(kind, func(_ context.Context, j Claimed) (any, error) {
		got = j
		return map[string]int{"pages": 3}, nil
	})
	if ran, err := w.RunOne(context.Background(), "w"); !ran || err != nil {
		t.Fatalf("RunOne = %v, %v", ran, err)
	}
	var p payload
	_ = json.Unmarshal(got.Payload, &p)
	if got.ID != jid || got.Attempt != 1 || got.MaxAttempts != DefaultMaxAttempts || p.N != 7 {
		t.Errorf("claimed %+v", got)
	}
	j := get(t, db, jid)
	if j.State != StateSucceeded || j.Attempts != 1 || string(j.Result) != `{"pages": 3}` || j.FinishedAt.IsZero() {
		t.Errorf("job %+v result %s", j, j.Result)
	}
	// Nothing left.
	if ran, err := w.RunOne(context.Background(), "w"); ran || err != nil {
		t.Errorf("second RunOne = %v, %v", ran, err)
	}
}

func TestRetriesWithBackoffThenFails(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	jid := enqueue(t, db, 1, EnqueueOptions{MaxAttempts: 3})
	clk := newClock()
	w := NewWorker(db, Options{Now: clk.Now, Backoff: func(a int) time.Duration { return time.Duration(a) * time.Hour }})
	var calls atomic.Int32
	w.Handle(kind, func(context.Context, Claimed) (any, error) {
		calls.Add(1)
		return nil, Coded("renderer_busy", errors.New("busy with secret content"))
	})
	ctx := context.Background()
	for attempt := 1; attempt <= 3; attempt++ {
		if ran, err := w.RunOne(ctx, "w"); !ran || err != nil {
			t.Fatalf("attempt %d: RunOne = %v, %v", attempt, ran, err)
		}
		j := get(t, db, jid)
		if j.Attempts != attempt || j.ErrorCode != "renderer_busy" {
			t.Fatalf("after attempt %d: %+v", attempt, j)
		}
		if attempt < 3 {
			if j.State != StateQueued {
				t.Fatalf("after attempt %d: state %s", attempt, j.State)
			}
			// Not due before the backoff has passed.
			if ran, _ := w.RunOne(ctx, "w"); ran {
				t.Fatal("ran before the backoff")
			}
			want := clk.Now().Add(time.Duration(attempt) * time.Hour)
			if d := j.RunAfter.Sub(want); d < -time.Second || d > time.Second {
				t.Errorf("run_after %s, want about %s", j.RunAfter, want)
			}
			clk.Add(time.Duration(attempt)*time.Hour + time.Second)
		}
	}
	j := get(t, db, jid)
	if j.State != StateFailed || calls.Load() != 3 || j.FinishedAt.IsZero() {
		t.Errorf("final %+v, %d calls", j, calls.Load())
	}
}

func TestPermanentFailure(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	jid := enqueue(t, db, 1, EnqueueOptions{})
	w := NewWorker(db, Options{})
	w.Handle(kind, func(context.Context, Claimed) (any, error) {
		return nil, Permanent(errors.New("no code"))
	})
	if _, err := w.RunOne(context.Background(), "w"); err != nil {
		t.Fatal(err)
	}
	if j := get(t, db, jid); j.State != StateFailed || j.Attempts != 1 || j.ErrorCode != CodeFailed {
		t.Errorf("%+v", j)
	}

	// A panic fails the job as well.
	jid = enqueue(t, db, 2, EnqueueOptions{})
	w.Handle(kind, func(context.Context, Claimed) (any, error) { panic("boom") })
	if _, err := w.RunOne(context.Background(), "w"); err != nil {
		t.Fatal(err)
	}
	if j := get(t, db, jid); j.State != StateFailed || j.ErrorCode != CodePanic {
		t.Errorf("%+v", j)
	}
}

// TestSurvivesRestart is the acceptance test of the job queue: a job claimed by a
// process that dies (no outcome, no lease renewal) is run again by the next
// process once the lease expires; a queued job waits for the next process.
func TestSurvivesRestart(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	ctx := context.Background()
	running := enqueue(t, db, 1, EnqueueOptions{MaxAttempts: 2})
	lastTry := enqueue(t, db, 2, EnqueueOptions{MaxAttempts: 1})
	queued := enqueue(t, db, 3, EnqueueOptions{})

	// The first process claims two jobs and dies.
	clk := newClock()
	before := NewWorker(db, Options{Lease: time.Minute, Now: clk.Now})
	before.Handle(kind, func(context.Context, Claimed) (any, error) { return nil, nil })
	for range 2 {
		j, _, err := before.claim(ctx, "dead-0")
		if err != nil || j == nil {
			t.Fatalf("claim = %v, %v", j, err)
		}
	}
	if j := get(t, db, running); j.State != StateRunning {
		t.Fatalf("%+v", j)
	}

	// The next process: a new worker with a new name; all it shares with
	// the first one is the database.
	after := NewWorker(db, Options{Lease: time.Minute, Now: clk.Now})
	var seen sync.Map
	after.Handle(kind, func(_ context.Context, j Claimed) (any, error) {
		seen.Store(j.ID, j.Attempt)
		return nil, nil
	})
	// The queued job runs at once; the claimed ones wait for their lease.
	for {
		ran, err := after.RunOne(ctx, "alive-0")
		if err != nil {
			t.Fatal(err)
		}
		if !ran {
			break
		}
	}
	if _, ok := seen.Load(queued); !ok || get(t, db, queued).State != StateSucceeded {
		t.Fatal("the queued job did not run after the restart")
	}
	if j := get(t, db, running); j.State != StateRunning {
		t.Fatalf("taken over before the lease expired: %+v", j)
	}

	clk.Add(time.Minute + time.Second)
	for {
		ran, err := after.RunOne(ctx, "alive-0")
		if err != nil {
			t.Fatal(err)
		}
		if !ran {
			break
		}
	}
	if a, ok := seen.Load(running); !ok || a != 2 {
		t.Errorf("the interrupted job ran as attempt %v", a)
	}
	if j := get(t, db, running); j.State != StateSucceeded || j.Attempts != 2 {
		t.Errorf("interrupted job: %+v", j)
	}
	if j := get(t, db, lastTry); j.State != StateFailed || j.ErrorCode != CodeAbandoned {
		t.Errorf("job without attempts left: %+v", j)
	}
	if _, ok := seen.Load(lastTry); ok {
		t.Error("an abandoned job ran")
	}
}

// TestFencing: a worker whose lease was taken over cannot record an outcome.
func TestFencing(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	ctx := context.Background()
	jid := enqueue(t, db, 1, EnqueueOptions{})
	clk := newClock()
	w := NewWorker(db, Options{Lease: time.Minute, Now: clk.Now})
	w.Handle(kind, func(context.Context, Claimed) (any, error) { return "stale", nil })
	stale, _, err := w.claim(ctx, "slow-0")
	if err != nil || stale == nil {
		t.Fatal(err)
	}
	clk.Add(2 * time.Minute)
	fresh, _, err := w.claim(ctx, "fast-0")
	if err != nil || fresh == nil || fresh.Attempt != 2 {
		t.Fatalf("takeover = %+v, %v", fresh, err)
	}
	w.run(ctx, "slow-0", *stale)
	j := get(t, db, jid)
	if j.State != StateRunning || j.Result != nil {
		t.Errorf("the stale worker recorded its outcome: %+v", j)
	}
	w.run(ctx, "fast-0", *fresh)
	if j := get(t, db, jid); j.State != StateSucceeded || string(j.Result) != `"stale"` || j.Attempts != 2 {
		t.Errorf("%+v", j)
	}
}

func TestLeaseLostCancelsHandler(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	jid := enqueue(t, db, 1, EnqueueOptions{})
	w := NewWorker(db, Options{Lease: 600 * time.Millisecond})
	cancelled := make(chan error, 1)
	w.Handle(kind, func(ctx context.Context, _ Claimed) (any, error) {
		// Another worker takes the job over.
		if _, err := db.ExecContext(context.Background(), "UPDATE jobs SET worker = 'thief', attempts = attempts + 1 WHERE id = ?", jid); err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			cancelled <- context.Cause(ctx)
		case <-time.After(10 * time.Second):
			cancelled <- nil
		}
		return "late", nil
	})
	if _, err := w.RunOne(context.Background(), "w"); err != nil {
		t.Fatal(err)
	}
	if err := <-cancelled; !errors.Is(err, errLeaseLost) {
		t.Errorf("handler context cause = %v", err)
	}
	if j := get(t, db, jid); j.State != StateRunning || j.Result != nil {
		t.Errorf("%+v", j)
	}
}

func TestShutdownRequeues(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	jid := enqueue(t, db, 1, EnqueueOptions{})
	w := NewWorker(db, Options{Poll: 50 * time.Millisecond})
	started := make(chan struct{})
	w.Handle(kind, func(ctx context.Context, _ Claimed) (any, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	<-started
	cancel()
	<-done
	if j := get(t, db, jid); j.State != StateQueued || j.Attempts != 0 || j.ErrorCode != "" {
		t.Errorf("after shutdown: %+v", j)
	}
}

// TestConcurrentWorkers: SKIP LOCKED hands every job to exactly one worker.
func TestConcurrentWorkers(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	const n = 40
	for i := range n {
		enqueue(t, db, i, EnqueueOptions{})
	}
	var runs sync.Map
	var total atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for p := range 3 { // three processes with four workers each
		w := NewWorker(db, Options{Concurrency: 4, Poll: 20 * time.Millisecond})
		w.Handle(kind, func(_ context.Context, j Claimed) (any, error) {
			c, _ := runs.LoadOrStore(j.ID, new(atomic.Int32))
			c.(*atomic.Int32).Add(1)
			time.Sleep(10 * time.Millisecond)
			if total.Add(1) == n {
				cancel()
			}
			return fmt.Sprintf("p%d", p), nil
		})
		wg.Go(func() { w.Run(ctx) })
	}
	select {
	case <-ctx.Done():
	case <-time.After(60 * time.Second):
		t.Fatal("jobs did not finish")
	}
	wg.Wait()
	count := 0
	runs.Range(func(_, v any) bool {
		count++
		if v.(*atomic.Int32).Load() != 1 {
			t.Error("a job ran more than once")
		}
		return true
	})
	if count != n {
		t.Errorf("%d distinct jobs ran, want %d", count, n)
	}

	// Two transactions claim different rows.
	enqueue(t, db, 100, EnqueueOptions{})
	enqueue(t, db, 101, EnqueueOptions{})
	tx1, _ := db.BeginTx(context.Background(), nil)
	defer func() { _ = tx1.Rollback() }()
	tx2, _ := db.BeginTx(context.Background(), nil)
	defer func() { _ = tx2.Rollback() }()
	now := time.Now().UTC()
	a, err1 := store.New(tx1).NextQueuedJob(context.Background(), store.NextQueuedJobParams{Kind: kind, RunAfter: now})
	b, err2 := store.New(tx2).NextQueuedJob(context.Background(), store.NextQueuedJobParams{Kind: kind, RunAfter: now})
	if err1 != nil || err2 != nil || a.ID == b.ID {
		t.Errorf("claims: %v %v, same row %v", err1, err2, a.ID == b.ID)
	}
}

func TestDeleteFinished(t *testing.T) {
	t.Parallel()
	db := mysqlServer.AppDB(t)
	done := enqueue(t, db, 1, EnqueueOptions{})
	waiting := enqueue(t, db, 2, EnqueueOptions{RunAfter: time.Now().Add(time.Hour)})
	w := NewWorker(db, Options{})
	w.Handle(kind, func(context.Context, Claimed) (any, error) { return nil, nil })
	if _, err := w.RunOne(context.Background(), "w"); err != nil {
		t.Fatal(err)
	}
	q := store.New(db)
	if n, err := DeleteFinished(context.Background(), q, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("too early: %d, %v", n, err)
	}
	if n, err := DeleteFinished(context.Background(), q, time.Now().Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("delete: %d, %v", n, err)
	}
	if _, err := getJob(context.Background(), db, done); !errors.Is(err, errJobNotFound) {
		t.Errorf("finished job still there: %v", err)
	}
	if get(t, db, waiting).State != StateQueued {
		t.Error("a queued job was deleted")
	}
}

// errJobNotFound is returned by getJob for an unknown job.
var errJobNotFound = errors.New("job not found")

// job is the state of a job, as the tests read it.
type job struct {
	ID         id.ID
	State      string
	Attempts   int
	RunAfter   time.Time
	ErrorCode  string
	Result     json.RawMessage
	FinishedAt time.Time
}

// getJob reads a job.
func getJob(ctx context.Context, db *sql.DB, jid id.ID) (job, error) {
	var (
		j        job
		result   []byte
		finished sql.NullTime
	)
	err := db.QueryRowContext(ctx, `SELECT id, state, attempts, run_after, error_code, result, finished_at
		FROM jobs WHERE id = ?`, jid).Scan(&j.ID, &j.State, &j.Attempts, &j.RunAfter, &j.ErrorCode, &result, &finished)
	if errors.Is(err, sql.ErrNoRows) {
		return job{}, errJobNotFound
	}
	j.Result, j.FinishedAt = result, finished.Time
	return j, err
}
