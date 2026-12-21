package markdown

import (
	"context"
	"errors"
	"testing"
	"time"
)

// holdKey simulates a running parse of key and returns its release.
func holdKey(t *testing.T, key string) func() {
	t.Helper()
	perKeyMu.Lock()
	if perKey[key] != nil {
		perKeyMu.Unlock()
		t.Fatalf("key %q already in use", key)
	}
	k := &keyLock{slot: make(chan struct{}, 1), users: 1}
	k.slot <- struct{}{}
	perKey[key] = k
	perKeyMu.Unlock()
	return func() {
		<-k.slot
		perKeyMu.Lock()
		if k.users--; k.users == 0 {
			delete(perKey, key)
		}
		perKeyMu.Unlock()
	}
}

func keyInUse(key string) bool {
	perKeyMu.Lock()
	defer perKeyMu.Unlock()
	return perKey[key] != nil
}

func TestParseForParses(t *testing.T) {
	t.Parallel()

	got, err := ParseFor(t.Context(), "parses", "# a")
	if err != nil || got.Type != TypeDocument || len(got.Children) != 1 || got.Children[0].Type != TypeHeading {
		t.Fatalf("ParseFor = %+v, %v", got, err)
	}
	if keyInUse("parses") {
		t.Error("lock of a finished key is kept")
	}
}

func TestParseForRunsOneParsePerKey(t *testing.T) {
	t.Parallel()

	release := holdKey(t, "busy")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := ParseFor(ctx, "busy", "a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second parse of a busy key: err = %v, want deadline exceeded", err)
	}

	// Another user is not held up by the busy one.
	done := make(chan error, 1)
	go func() {
		_, err := ParseFor(t.Context(), "other", "a")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parse of another key waited for the busy key")
	}

	// The waiting request runs once the running one is done.
	go func() {
		_, err := ParseFor(t.Context(), "busy", "a")
		done <- err
	}()
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiting parse did not run after the key was released")
	}
	if keyInUse("busy") {
		t.Error("lock of a finished key is kept")
	}
}
