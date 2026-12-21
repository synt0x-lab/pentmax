// Package ratelimit provides an in-memory token-bucket limiter keyed by
// string (e.g. a client address), used for sign-in throttling per client.
//
// State lives in process memory: it is lost on restart and not shared
// between instances. Pentmax runs as a single instance; the
// account lockout, which is the stronger control, is stored in the database.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

// DefaultMaxKeys bounds the number of tracked keys.
const DefaultMaxKeys = 100_000

// Limiter allows limit events per window and key, with bursts up to limit.
type Limiter struct {
	mu       sync.Mutex
	capacity float64
	perSec   float64
	maxKeys  int
	now      func() time.Time
	buckets  map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New returns a limiter for limit events per window. now may be nil
// (time.Now).
func New(limit int, window time.Duration, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		capacity: float64(limit),
		perSec:   float64(limit) / window.Seconds(),
		maxKeys:  DefaultMaxKeys,
		now:      now,
		buckets:  make(map[string]*bucket),
	}
}

// Allow consumes one token for key and reports whether it was available.
//
// When the key table is full and no idle key can be evicted, new keys are
// allowed without being tracked (fail open). Failing closed would let an
// attacker with many addresses block sign-in for everyone; the per-account
// lockout still applies.
func (l *Limiter) Allow(key string) bool {
	ok, _ := l.Take(key)
	return ok
}

// Take is Allow that also says, when it refuses, how long until the next
// token (for Retry-After; at least one second).
func (l *Limiter) Take(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.evictFull(now)
			if len(l.buckets) >= l.maxKeys {
				return true, 0
			}
		}
		b = &bucket{tokens: l.capacity, last: now}
		l.buckets[key] = b
	}

	b.refill(now, l.perSec, l.capacity)
	if b.tokens < 1 {
		wait := time.Duration(math.Ceil((1 - b.tokens) / l.perSec * float64(time.Second)))
		return false, max(wait, time.Second)
	}
	b.tokens--
	return true, 0
}

// Blocked reports whether key has no token left, without consuming one: a
// caller that counts only failures (Take after a failed attempt) checks it
// before an attempt. An untracked key is never blocked.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		return false
	}
	b.refill(l.now(), l.perSec, l.capacity)
	return b.tokens < 1
}

// Sweep removes keys whose buckets have refilled completely; they carry no
// information. Call it periodically.
func (l *Limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evictFull(l.now())
}

// Len returns the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) evictFull(now time.Time) {
	for k, b := range l.buckets {
		b.refill(now, l.perSec, l.capacity)
		if b.tokens >= l.capacity {
			delete(l.buckets, k)
		}
	}
}

func (b *bucket) refill(now time.Time, perSec, capacity float64) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(capacity, b.tokens+elapsed*perSec)
	}
	b.last = now
}
