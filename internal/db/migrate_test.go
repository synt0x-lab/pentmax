package db

import "testing"

// TestMigrationLockWaitsBelowTheReadTimeout keeps every single GET_LOCK wait
// well below the connection's read timeout, which cut long waits off as
// "invalid connection" in earlier versions, and the whole
// wait long enough for a slow migration run.
func TestMigrationLockWaitsBelowTheReadTimeout(t *testing.T) {
	t.Parallel()
	if lockPoll*4 > ioTimeout {
		t.Errorf("lockPoll %s is not well below ioTimeout %s", lockPoll, ioTimeout)
	}
	if lockTimeout <= ioTimeout {
		t.Errorf("lockTimeout %s does not outlast ioTimeout %s", lockTimeout, ioTimeout)
	}
}
