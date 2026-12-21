package ratelimit

import (
	"strconv"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestLimiterTriggersAtLimit(t *testing.T) {
	t.Parallel()

	c := &clock{t: time.Unix(0, 0)}
	l := New(5, 10*time.Minute, c.now)
	for i := range 5 {
		if !l.Allow("a") {
			t.Fatalf("attempt %d denied, want allowed", i+1)
		}
	}
	if l.Allow("a") {
		t.Fatal("attempt 6 allowed, want denied")
	}
	if !l.Allow("b") {
		t.Error("other key affected by key a")
	}

	// One token refills every window/limit = 2 minutes.
	c.advance(119 * time.Second)
	if l.Allow("a") {
		t.Error("allowed before a token refilled")
	}
	c.advance(time.Second)
	if !l.Allow("a") {
		t.Error("denied after a token refilled")
	}
	if l.Allow("a") {
		t.Error("more than one token refilled")
	}

	// A long pause refills to capacity, never beyond.
	c.advance(24 * time.Hour)
	for i := range 5 {
		if !l.Allow("a") {
			t.Fatalf("after refill: attempt %d denied", i+1)
		}
	}
	if l.Allow("a") {
		t.Error("bucket exceeded its capacity")
	}
}

func TestLimiterSweepAndFailOpen(t *testing.T) {
	t.Parallel()

	c := &clock{t: time.Unix(0, 0)}
	l := New(2, time.Minute, c.now)
	l.maxKeys = 3
	for i := range 3 {
		l.Allow(strconv.Itoa(i))
	}
	if l.Len() != 3 {
		t.Fatalf("Len = %d, want 3", l.Len())
	}
	// Table full, nothing idle: a new key is allowed but not tracked.
	if !l.Allow("new") || l.Len() != 3 {
		t.Errorf("full table: allowed/len = %d, want fail-open without tracking", l.Len())
	}
	// Existing keys stay limited.
	l.Allow("0")
	if l.Allow("0") {
		t.Error("tracked key no longer limited when the table is full")
	}

	c.advance(time.Hour)
	l.Sweep()
	if l.Len() != 0 {
		t.Errorf("Len after sweep = %d, want 0", l.Len())
	}
}

func TestLimiterConcurrent(t *testing.T) {
	t.Parallel()

	l := New(100, time.Hour, nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for range 50 {
		wg.Go(func() {
			for range 10 {
				if l.Allow("k") {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	if allowed != 100 {
		t.Errorf("allowed = %d, want exactly 100", allowed)
	}
}

func TestTakeSaysHowLongToWait(t *testing.T) {
	t.Parallel()

	c := &clock{t: time.Unix(0, 0)}
	l := New(60, 10*time.Minute, c.now) // one token every 10 s
	for i := range 60 {
		if ok, wait := l.Take("a"); !ok || wait != 0 {
			t.Fatalf("take %d = %v %v", i+1, ok, wait)
		}
	}
	if ok, wait := l.Take("a"); ok || wait != 10*time.Second {
		t.Fatalf("take 61 = %v %v, want refused for 10s", ok, wait)
	}
	c.advance(7 * time.Second)
	if ok, wait := l.Take("a"); ok || wait != 3*time.Second {
		t.Fatalf("after 7s = %v %v, want refused for 3s", ok, wait)
	}
	c.advance(2900 * time.Millisecond)
	if ok, wait := l.Take("a"); ok || wait != time.Second {
		t.Fatalf("100 ms before the token = %v %v, want at least one second", ok, wait)
	}
	c.advance(100 * time.Millisecond)
	if ok, _ := l.Take("a"); !ok {
		t.Fatal("refused after the token came back")
	}
}

func TestBlockedDoesNotConsume(t *testing.T) {
	t.Parallel()

	c := &clock{t: time.Unix(0, 0)}
	l := New(2, time.Minute, c.now)
	if l.Blocked("a") || l.Len() != 0 {
		t.Fatal("an untracked key is blocked or tracked")
	}
	l.Allow("a")
	for range 5 {
		if l.Blocked("a") {
			t.Fatal("Blocked consumed a token")
		}
	}
	l.Allow("a")
	if !l.Blocked("a") {
		t.Fatal("not blocked after the limit")
	}
	c.advance(30 * time.Second) // one token back
	if l.Blocked("a") {
		t.Fatal("still blocked after the refill")
	}
}
