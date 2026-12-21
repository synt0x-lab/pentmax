package db

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestSkipLockedQueriesForceAnIndex: a claim query with FOR UPDATE SKIP
// LOCKED must force the index that gives its order. With a full scan and a
// sort, MySQL locks every matching row before LIMIT picks one, so the other
// workers find nothing until the claim commits; the optimizer chooses that
// plan when unpurged delete-marked index entries inflate its estimate
// (found as a flaky TestConcurrentWorkers).
func TestSkipLockedQueriesForceAnIndex(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("queries", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no query files: %v", err)
	}
	name := regexp.MustCompile(`(?m)^-- name: (\w+)`)
	found := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for q := range strings.SplitSeq(string(b), ";") {
			if !strings.Contains(q, "SKIP LOCKED") {
				continue
			}
			found++
			if !strings.Contains(q, "FORCE INDEX") {
				m := name.FindStringSubmatch(q)
				t.Errorf("%s: %v uses SKIP LOCKED without FORCE INDEX", f, m)
			}
		}
	}
	if found == 0 {
		t.Error("no SKIP LOCKED query found; the test reads the wrong files")
	}
}

// TestSessionRevocationForcesTheUserIndex: deleting a user's sessions must
// force the user index. With a scan of the primary key, two password
// changes lock each other's sessions and deadlock (found as a failing
// TestConcurrentPasswordChangesDoNotDeadlock).
func TestSessionRevocationForcesTheUserIndex(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("queries", "sessions.sql"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := map[string]string{}
	for blk := range strings.SplitSeq(string(b), "-- name: ") {
		if name, body, ok := strings.Cut(blk, " "); ok {
			blocks[name] = body
		}
	}
	if !strings.Contains(blocks["DeleteUserSessions"], "DELETE /*+ INDEX(sessions ix_sessions_user) */ FROM sessions") {
		t.Error("DeleteUserSessions does not force ix_sessions_user")
	}
}
