//go:build integration

package audit_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

// rotatedKey is a second chain key for rotation tests (test fixture).
const rotatedKey = "Pn6Wd1Kx8Rf3Vb7Lq2Tz9Hm4Jc0Ys5Ue1Ga6Io" // Test fixture. gitleaks:allow

type fixture struct {
	app, mig, root *sql.DB
	schema         string
}

// newFixture migrates a fresh schema and connects with all three accounts.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	cfg := mysqlServer.Database(t)
	mig, err := db.Open(t.Context(), cfg, db.RoleMigrate, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mig.Close() })
	m, err := db.NewMigrator(mig, cfg.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	app, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return &fixture{app: app, mig: mig, root: mysqlServer.Root(t), schema: cfg.Name}
}

func (f *fixture) rootExec(t *testing.T, stmts ...string) {
	t.Helper()
	for _, s := range stmts {
		s = strings.ReplaceAll(s, "{db}", "`"+f.schema+"`")
		if _, err := f.root.ExecContext(t.Context(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func event(i int) audit.Event {
	return audit.Event{
		Action: audit.ActionUserUpdate, Outcome: audit.OutcomeSuccess, Source: audit.SourceCLI,
		Details: map[string]string{"n": fmt.Sprint(i)},
	}
}

func seed(t *testing.T, l *audit.Log, n int) {
	t.Helper()
	for i := range n {
		l.Record(t.Context(), event(i+1))
	}
}

func TestAppendAndVerify(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var logBuf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logBuf, nil))
	l := audittest.New(t, f.app, log, nil)

	if res := audittest.Verify(t, f.app); res.Events != 0 {
		t.Fatalf("fresh chain has %d events", res.Events)
	}
	actor, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	l.Record(t.Context(), audit.Event{Action: audit.ActionSignIn, Outcome: audit.OutcomeSuccess, ActorID: actor, ClientIP: "2001:db8::1"})
	err = l.Atomic(t.Context(), func(_ *sql.Tx, record func(audit.Event)) error {
		record(event(1))
		record(event(2))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	recs := audittest.Records(t, f.app)
	if len(recs) != 3 {
		t.Fatalf("%d records, want 3", len(recs))
	}
	if r := recs[0]; r.ActorID != actor || r.Source != audit.SourceHTTP || r.ClientIP != "2001:db8::1" || r.TargetID != (id.ID{}) {
		t.Errorf("first record = %+v", r)
	}
	res := audittest.Verify(t, f.app)
	if res.Events != 3 || res.HeadHash != hex.EncodeToString(recs[2].Hash) || res.KeyIDs[audit.KeyID([]byte(audittest.Key))] != 3 {
		t.Errorf("verify = %+v", res)
	}
	// Forwarded with the chain position: an off-host copy of the anchor.
	if out := logBuf.String(); strings.Count(out, `"msg":"audit event"`) != 3 || !strings.Contains(out, `"hash":"`+res.HeadHash+`"`) {
		t.Errorf("forwarded log:\n%s", out)
	}
}

func TestAtomicRollsBackEverything(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	l := audittest.New(t, f.app, nil, nil)
	seed(t, l, 1)

	boom := errors.New("change failed")
	err := l.Atomic(t.Context(), func(_ *sql.Tx, record func(audit.Event)) error {
		record(event(2))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Atomic = %v", err)
	}
	// An invalid event fails the whole transaction, including the change.
	err = l.Atomic(t.Context(), func(tx *sql.Tx, record func(audit.Event)) error {
		if _, err := tx.ExecContext(t.Context(), "UPDATE instance SET created_at = created_at"); err != nil {
			return err
		}
		record(audit.Event{Action: "x", Outcome: "bogus"})
		return nil
	})
	if err == nil {
		t.Fatal("Atomic accepted an invalid event")
	}
	if res := audittest.Verify(t, f.app); res.Events != 1 {
		t.Errorf("chain has %d events, want 1", res.Events)
	}
}

func TestRecordFailureFallsBackToLog(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var logBuf bytes.Buffer
	l := audittest.New(t, f.app, slog.New(slog.NewJSONHandler(&logBuf, nil)), nil)
	l.Record(t.Context(), audit.Event{Action: audit.ActionSignIn, Outcome: audit.OutcomeFailure, ClientIP: strings.Repeat("1", 46)})
	if out := logBuf.String(); !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, "audit write failed") || !strings.Contains(out, `"action":"auth.sign_in"`) {
		t.Errorf("fallback log:\n%s", out)
	}
	if n := len(audittest.Records(t, f.app)); n != 0 {
		t.Errorf("%d records stored", n)
	}
}

// TestConcurrentAppendsFormOneChain: writers serialize on the chain head.
func TestConcurrentAppendsFormOneChain(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	l := audittest.New(t, f.app, nil, nil)
	const writers, each = 8, 10
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				if w%2 == 0 {
					l.Record(context.Background(), event(i))
					continue
				}
				errs <- l.Atomic(context.Background(), func(_ *sql.Tx, record func(audit.Event)) error {
					record(event(i))
					return nil
				})
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if res := audittest.Verify(t, f.app); res.Events != writers*each {
		t.Errorf("chain has %d events, want %d", res.Events, writers*each)
	}
}

// TestAppendOnly: no account the application uses can change or remove
// events; the application account cannot remove the protection either.
func TestAppendOnly(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	seed(t, audittest.New(t, f.app, nil, nil), 2)

	for name, conn := range map[string]*sql.DB{"app": f.app, "migrate": f.mig} {
		for _, stmt := range []string{
			"UPDATE audit_events SET client_ip = '203.0.113.1' WHERE seq = 1",
			"DELETE FROM audit_events WHERE seq = 2",
			"DELETE FROM audit_chain_head",
		} {
			_, err := conn.ExecContext(t.Context(), stmt)
			if err == nil || !strings.Contains(err.Error(), "append-only") && !strings.Contains(err.Error(), "cannot be deleted") {
				t.Errorf("%s: %q = %v, want the trigger to refuse", name, stmt, err)
			}
		}
	}
	for _, stmt := range []string{
		"DROP TRIGGER tr_audit_events_no_update",
		"DROP TRIGGER tr_audit_events_no_delete",
		"TRUNCATE TABLE audit_events",
		"DROP TABLE audit_events",
		"ALTER TABLE audit_events ADD COLUMN x INT",
		"INSERT INTO audit_chain_head (id, seq, hash) VALUES (2, 0, UNHEX(REPEAT('00', 32)))",
	} {
		if _, err := f.app.ExecContext(t.Context(), stmt); err == nil {
			t.Errorf("app account: %q succeeded", stmt)
		}
	}
	if res := audittest.Verify(t, f.app); res.Events != 2 {
		t.Errorf("chain has %d events, want 2", res.Events)
	}
}

// TestVerifyDetectsTampering covers the acceptance criterion: any
// tampered row is detected. Root (who can drop the triggers) tampers.
func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()

	dropTriggers := []string{
		"DROP TRIGGER {db}.tr_audit_events_no_update",
		"DROP TRIGGER {db}.tr_audit_events_no_delete",
	}
	cases := []struct {
		name   string
		stmts  []string
		seq    uint64
		reason string
	}{
		{"modified details", []string{"UPDATE {db}.audit_events SET details = '{\"n\":\"9\"}' WHERE seq = 3"}, 3, "hash mismatch"},
		{"modified time", []string{"UPDATE {db}.audit_events SET occurred_at = occurred_at + INTERVAL 1 SECOND WHERE seq = 2"}, 2, "hash mismatch"},
		// A valid identifier of someone else, and a value that is no identifier.
		{"modified actor", []string{"UPDATE {db}.audit_events SET actor_id = UNHEX('019a8f3c7b2e7d4f8a1b2c3d4e5f6a7b') WHERE seq = 1"}, 1, "hash mismatch"},
		{"actor replaced by garbage", []string{"UPDATE {db}.audit_events SET actor_id = UNHEX(REPEAT('ab', 16)) WHERE seq = 1"}, 1, "actor_id is not a valid identifier"},
		{"target replaced by garbage", []string{"UPDATE {db}.audit_events SET target_id = UNHEX('00ff') WHERE seq = 2"}, 2, "target_id is not a valid identifier"},
		{"deleted middle row", []string{"DELETE FROM {db}.audit_events WHERE seq = 3"}, 3, "missing"},
		{"deleted first row", []string{"DELETE FROM {db}.audit_events WHERE seq = 1"}, 1, "missing"},
		{"deleted tail", []string{"DELETE FROM {db}.audit_events WHERE seq >= 4"}, 4, "deleted from the end"},
		{"swapped rows", []string{
			"UPDATE {db}.audit_events SET seq = 100 WHERE seq = 2",
			"UPDATE {db}.audit_events SET seq = 2 WHERE seq = 3",
			"UPDATE {db}.audit_events SET seq = 3 WHERE seq = 100",
		}, 2, "prev_hash"},
		{"copied hash with altered content", []string{
			"UPDATE {db}.audit_events e JOIN {db}.audit_events o ON o.seq = 4 SET e.details = o.details WHERE e.seq = 3",
		}, 3, "hash mismatch"},
		{"relinked prev_hash", []string{"UPDATE {db}.audit_events SET prev_hash = UNHEX(REPEAT('00', 32)) WHERE seq = 2"}, 2, "prev_hash"},
		{"head moved back", []string{"UPDATE {db}.audit_chain_head SET seq = 4"}, 0, "head"},
		{"head hash rewritten", []string{"UPDATE {db}.audit_chain_head SET hash = UNHEX(REPEAT('11', 32))"}, 0, "head"},
		{"row appended outside the writer", []string{
			"INSERT INTO {db}.audit_events (seq, occurred_at, action, outcome, source, client_ip, request_id, details, key_id, prev_hash, hash) " +
				"SELECT 6, occurred_at, action, outcome, source, client_ip, request_id, details, key_id, hash, hash FROM {db}.audit_events WHERE seq = 5",
		}, 6, "beyond the chain head"},
		{"head removed", []string{"DROP TRIGGER {db}.tr_audit_chain_head_no_delete", "DELETE FROM {db}.audit_chain_head"}, 0, "head is missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			seed(t, audittest.New(t, f.app, nil, nil), 5)
			audittest.Verify(t, f.app)
			f.rootExec(t, append(dropTriggers, tc.stmts...)...)

			_, err := audit.Verify(t.Context(), f.app, audittest.Keyring(t), nil)
			var ce *audit.ChainError
			if !errors.As(err, &ce) {
				t.Fatalf("Verify = %v, want a ChainError", err)
			}
			if ce.Seq != tc.seq || !strings.Contains(ce.Reason, tc.reason) {
				t.Errorf("Verify = %v, want seq %d and %q", ce, tc.seq, tc.reason)
			}
		})
	}
}

// TestTailTruncationNeedsAnAnchor documents an accepted limit of the hash chain:
// root who deletes the newest events and also rewinds the head to the last
// remaining event produces a chain that verifies. Only a head hash recorded
// elsewhere (forwarded log, `audit verify` output) reveals it.
func TestTailTruncationNeedsAnAnchor(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	seed(t, audittest.New(t, f.app, nil, nil), 5)
	anchor := audittest.Verify(t, f.app).HeadHash

	f.rootExec(t,
		"DROP TRIGGER {db}.tr_audit_events_no_delete",
		"DELETE FROM {db}.audit_events WHERE seq = 5",
		"UPDATE {db}.audit_chain_head h JOIN {db}.audit_events e ON e.seq = 4 SET h.seq = 4, h.hash = e.hash",
	)
	res := audittest.Verify(t, f.app)
	if res.Events != 4 {
		t.Fatalf("verified %d events", res.Events)
	}
	if res.HeadHash == anchor {
		t.Error("head hash unchanged after truncation")
	}
}

// TestAnchorsDetectTruncation: the truncation above verifies on its own,
// but not against an anchor recorded before it.
func TestAnchorsDetectTruncation(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	seed(t, audittest.New(t, f.app, nil, nil), 5)
	at3, err := audit.ParseAnchor("3:" + headAt(t, f, 3))
	if err != nil {
		t.Fatal(err)
	}
	at5, err := audit.ParseAnchor(audittest.Verify(t, f.app).Head())
	if err != nil || at5.Seq != 5 {
		t.Fatalf("head anchor = %+v, %v", at5, err)
	}

	// Intact: both anchors match.
	res, err := audit.Verify(t.Context(), f.app, audittest.Keyring(t), []audit.Anchor{at3, at5})
	if err != nil || res.Anchors != 2 || res.Events != 5 {
		t.Fatalf("intact chain: %+v, %v", res, err)
	}

	f.rootExec(t,
		"DROP TRIGGER {db}.tr_audit_events_no_delete",
		"DELETE FROM {db}.audit_events WHERE seq = 5",
		"UPDATE {db}.audit_chain_head h JOIN {db}.audit_events e ON e.seq = 4 SET h.seq = 4, h.hash = e.hash",
	)
	// The older anchor still matches; the newer one is beyond the head.
	if res, err := audit.Verify(t.Context(), f.app, audittest.Keyring(t), []audit.Anchor{at3}); err != nil || res.Anchors != 1 {
		t.Errorf("anchor before the truncation: %+v, %v", res, err)
	}
	_, err = audit.Verify(t.Context(), f.app, audittest.Keyring(t), []audit.Anchor{at3, at5})
	var ce *audit.ChainError
	if !errors.As(err, &ce) || ce.Seq != 5 || !strings.Contains(ce.Reason, "deleted from the end") {
		t.Errorf("truncated chain against the anchor: %v", err)
	}

	// A rebuilt chain (same length, different events) differs at the anchor.
	wrong := at3
	wrong.Hash = make([]byte, 32)
	_, err = audit.Verify(t.Context(), f.app, audittest.Keyring(t), []audit.Anchor{wrong})
	if !errors.As(err, &ce) || ce.Seq != 3 || !strings.Contains(ce.Reason, "rewritten") {
		t.Errorf("rewritten chain against the anchor: %v", err)
	}
	if _, err := audit.Verify(t.Context(), f.app, audittest.Keyring(t), []audit.Anchor{at3, wrong}); err == nil ||
		!strings.Contains(err.Error(), "disagree") {
		t.Errorf("contradicting anchors: %v", err)
	}
}

// headAt returns the hash of event seq, read with the root account.
func headAt(t *testing.T, f *fixture, seq int) string {
	t.Helper()
	var h []byte
	if err := f.root.QueryRowContext(t.Context(), "SELECT hash FROM `"+f.schema+"`.audit_events WHERE seq = ?", seq).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h)
}

// TestCheckpoints: the server logs the chain head as an anchor at start and
// on every interval, also when no event was added in between.
func TestCheckpoints(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	inst, err := db.EnsureInstance(t.Context(), store.New(f.app))
	if err != nil {
		t.Fatal(err)
	}
	// Forwarding off: checkpoints are written anyway.
	var mu sync.Mutex
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &mu, w: &buf}, nil))
	l := audit.New(audit.Options{DB: f.app, Keys: audittest.Keyring(t), Log: log})

	// Before the first event: position 0.
	a, err := l.Anchor(t.Context())
	if err != nil || a.Seq != 0 || a.InstanceID != inst.ID {
		t.Fatalf("empty chain anchor = %+v, %v", a, err)
	}
	seed(t, l, 3)
	want := audittest.Verify(t, f.app).Head()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { l.RunCheckpoints(ctx, 20*time.Millisecond); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		n := strings.Count(buf.String(), `"msg":"audit checkpoint"`)
		mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d checkpoints within the deadline", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	out := buf.String()
	mu.Unlock()
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if !strings.Contains(line, "audit checkpoint") {
			continue
		}
		var rec struct {
			Checkpoint bool   `json:"audit_checkpoint"`
			Seq        uint64 `json:"seq"`
			Anchor     string `json:"anchor"`
			InstanceID string `json:"instance_id"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		// No event in between: every checkpoint repeats the same anchor.
		if !rec.Checkpoint || rec.Seq != 3 || rec.Anchor != want || rec.InstanceID != inst.ID.String() {
			t.Errorf("checkpoint = %s, want anchor %s", line, want)
		}
	}
	if n := len(audittest.Events(t, f.app)); n != 3 {
		t.Errorf("checkpoints added audit events: %d", n)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestKeyRotation(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	seed(t, audittest.New(t, f.app, nil, nil), 2)

	both, err := audit.NewKeyring([]byte(audittest.Key), []byte(rotatedKey))
	if err != nil {
		t.Fatal(err)
	}
	rotated := audit.New(audit.Options{DB: f.app, Keys: both, Log: slog.New(slog.DiscardHandler)})
	seed(t, rotated, 3)

	res, err := audit.Verify(t.Context(), f.app, both, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Events != 5 || res.KeyIDs[audit.KeyID([]byte(audittest.Key))] != 2 || res.KeyIDs[audit.KeyID([]byte(rotatedKey))] != 3 {
		t.Errorf("verify = %+v", res)
	}

	// Dropping the old key from the file makes its events unverifiable.
	onlyNew, err := audit.NewKeyring([]byte(rotatedKey))
	if err != nil {
		t.Fatal(err)
	}
	_, err = audit.Verify(t.Context(), f.app, onlyNew, nil)
	var ce *audit.ChainError
	if !errors.As(err, &ce) || ce.Seq != 1 || !strings.Contains(ce.Reason, "unknown key") {
		t.Errorf("verify without the old key = %v", err)
	}
	// A chain signed with another key entirely does not verify.
	if _, err := audit.Verify(t.Context(), f.app, audittest.Keyring(t), nil); !errors.As(err, &ce) || ce.Seq != 3 {
		t.Errorf("verify without the new key = %v", err)
	}
}
