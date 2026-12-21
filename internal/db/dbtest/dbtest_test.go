//go:build integration

package dbtest

import (
	"errors"
	"fmt"
	"testing"
)

// TestReaperNotReady checks the match against the messages testcontainers-go
// v0.44 gave in failed runs; recheck it when the library is upgraded.
func TestReaperNotReady(t *testing.T) {
	t.Parallel()
	for _, msg := range []string{
		`generic container: create container: reaper: from container "3389391e": wait for reaper 3389391e: context deadline exceeded`,
		`generic container: create container: reaper: from container "b108c86b": port endpoint: invalid port 'invalid port': invalid syntax`,
	} {
		if !reaperNotReady(fmt.Errorf("starting: %w", errors.New(msg))) {
			t.Errorf("%q is not recognized", msg)
		}
	}
	for _, err := range []error{
		errors.New("generic container: wait until ready: context deadline exceeded"),
		errors.New("init script: the pentmax schema is missing"),
	} {
		if reaperNotReady(err) {
			t.Errorf("%v is retried", err)
		}
	}
}
