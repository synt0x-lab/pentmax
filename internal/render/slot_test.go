package render

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSlot(t *testing.T) {
	t.Parallel()
	s := NewSlot()
	release, err := s.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := s.Acquire(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second acquire while held: %v", err)
	}
	release()
	again, err := s.Acquire(t.Context())
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again()
}
