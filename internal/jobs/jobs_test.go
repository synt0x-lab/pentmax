package jobs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/store"
)

func TestEnqueueRejects(t *testing.T) {
	t.Parallel()
	q := store.New(nil) // never reached
	ctx := context.Background()
	for name, tc := range map[string]struct {
		kind    string
		payload any
		o       EnqueueOptions
	}{
		"kind":     {"Bad Kind", nil, EnqueueOptions{}},
		"empty":    {"", nil, EnqueueOptions{}},
		"payload":  {"ok", strings.Repeat("x", MaxPayloadBytes), EnqueueOptions{}},
		"marshal":  {"ok", func() {}, EnqueueOptions{}},
		"attempts": {"ok", nil, EnqueueOptions{MaxAttempts: 101}},
		"negative": {"ok", nil, EnqueueOptions{MaxAttempts: -1}},
	} {
		if _, err := Enqueue(ctx, q, tc.kind, tc.payload, tc.o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestErrorCode(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]string{
		errors.New("x"):                          CodeFailed,
		Coded("render_timeout", errors.New("x")): "render_timeout",
		Permanent(Coded("a.b", errors.New("x"))): "a.b",
		Coded("Not Valid", errors.New("x")):      CodeFailed,
	} {
		if got := errorCode(err); got != want {
			t.Errorf("errorCode(%v) = %q, want %q", err, got, want)
		}
	}
	if !IsPermanent(Permanent(errors.New("x"))) || IsPermanent(errors.New("x")) || Permanent(nil) != nil {
		t.Error("Permanent")
	}
}

func TestDefaultBackoff(t *testing.T) {
	t.Parallel()
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute}
	for i, w := range want {
		if got := DefaultBackoff(i + 1); got != w {
			t.Errorf("attempt %d: %s, want %s", i+1, got, w)
		}
	}
	if got := DefaultBackoff(50); got != 15*time.Minute {
		t.Errorf("cap: %s", got)
	}
}

func TestMarshalResult(t *testing.T) {
	t.Parallel()
	if raw, err := marshalResult(nil); raw != nil || err != nil {
		t.Error("nil result")
	}
	if _, err := marshalResult(strings.Repeat("x", MaxResultBytes)); err == nil {
		t.Error("oversized result accepted")
	}
}
