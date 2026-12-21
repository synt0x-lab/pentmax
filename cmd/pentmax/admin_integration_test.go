//go:build integration

package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

// TestAdminBootstrap walks through the operator workflow of user administration: a
// fresh installation has no users, `admin create` makes the first admin,
// `set-password` recovers an account, and every action is audited in the
// audit table without revealing the password anywhere.
func TestAdminBootstrap(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	environ := environFor(t, cfg)
	const (
		first  = "violet otter balances 42 teacups"
		second = "copper heron sings 9 old tunes"
	)
	var outputs []string
	admin := func(stdin string, args ...string) (int, string, string) {
		t.Helper()
		code, stdout, stderr := runCmdEnv(t, t.Context(), env{stdin: strings.NewReader(stdin), environ: environ}, append([]string{"admin"}, args...)...)
		outputs = append(outputs, stdout, stderr)
		return code, stdout, stderr
	}

	// The schema must exist first.
	code, _, stderr := admin("", "list")
	if code != exitError || !strings.Contains(stderr, "pentmax migrate up") {
		t.Fatalf("list before migrate: code=%d\n%s", code, stderr)
	}
	if code, stdout, stderr := runCmd(t, t.Context(), environ, "migrate", "up"); code != exitOK {
		t.Fatalf("migrate up: %s\n%s", stdout, stderr)
	}

	code, stdout, _ := admin("", "list")
	if code != exitOK || strings.Count(strings.TrimSpace(stdout), "\n") != 0 {
		t.Fatalf("fresh installation lists users: code=%d\n%s", code, stdout)
	}

	code, stdout, stderr = admin(first+"\n", "create", "-email", "Ada@Example.test", "-name", "Ada", "-password-stdin")
	if code != exitOK || !strings.Contains(stdout, "created ada@example.test (admin") {
		t.Fatalf("create: code=%d\n%s\n%s", code, stdout, stderr)
	}
	// Forwarded to stderr (audit.forward: log) with its chain position.
	if !strings.Contains(stderr, `"action":"user.create"`) || !strings.Contains(stderr, `"source":"cli"`) || !strings.Contains(stderr, `"seq":1`) {
		t.Errorf("create not forwarded:\n%s", stderr)
	}

	// Weak passwords and duplicates are refused.
	code, _, stderr = admin("password\n", "create", "-email", "bob@example.test", "-name", "Bob", "-role", "pentester", "-password-stdin")
	if code != exitError || !strings.Contains(stderr, "does not meet the policy") {
		t.Errorf("weak password: code=%d\n%s", code, stderr)
	}
	code, _, stderr = admin(second+"\n", "create", "-email", "ada@example.test", "-name", "Ada 2", "-password-stdin")
	if code != exitError || !strings.Contains(stderr, "already in use") {
		t.Errorf("duplicate: code=%d\n%s", code, stderr)
	}

	code, stdout, stderr = admin(second+"\n", "set-password", "-email", "ada@example.test", "-temporary", "-password-stdin")
	if code != exitOK || !strings.Contains(stdout, "all sessions revoked") || !strings.Contains(stdout, "must be changed") {
		t.Fatalf("set-password: code=%d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, _ = admin("", "unlock", "-email", "ada@example.test")
	if code != exitOK || !strings.Contains(stdout, "unlocked ada@example.test") {
		t.Errorf("unlock: code=%d\n%s", code, stdout)
	}
	code, _, stderr = admin("", "unlock", "-email", "nobody@example.test")
	if code != exitError || !strings.Contains(stderr, "no user with this e-mail address") {
		t.Errorf("unlock unknown: code=%d\n%s", code, stderr)
	}

	code, stdout, _ = admin("", "list")
	if code != exitOK || !strings.Contains(stdout, "ada@example.test") || !strings.Contains(stdout, "must change password") {
		t.Errorf("list: code=%d\n%s", code, stdout)
	}

	// The audit table holds exactly the three changes, from the CLI.
	pool, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	var actions []string
	for _, r := range audittest.Records(t, pool) {
		if r.Source != audit.SourceCLI || r.Outcome != audit.OutcomeSuccess {
			t.Errorf("unexpected event %+v", r)
		}
		actions = append(actions, r.Action)
		outputs = append(outputs, r.Details)
	}
	if got, want := strings.Join(actions, ","), "user.create,user.set_password,user.unlock"; got != want {
		t.Errorf("audited actions = %s, want %s", got, want)
	}

	for _, out := range outputs {
		if strings.Contains(out, first) || strings.Contains(out, second) {
			t.Fatalf("password leaked into output or audit log:\n%s", out)
		}
	}
	assertNoSecrets(t, cfg, outputs...)
}

// TestAuditVerify covers the acceptance criterion end to end: `pentmax
// audit verify` passes on an intact chain and exits 3 after root tampered
// with a row.
func TestAuditVerify(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	environ := environFor(t, cfg)
	if code, stdout, stderr := runCmd(t, t.Context(), environ, "migrate", "up"); code != exitOK {
		t.Fatalf("migrate up: %s\n%s", stdout, stderr)
	}

	code, stdout, stderr := runCmd(t, t.Context(), environ, "audit", "verify")
	if code != exitOK || !strings.Contains(stdout, "OK: 0 events verified") {
		t.Fatalf("verify empty chain: code=%d\n%s\n%s", code, stdout, stderr)
	}

	for _, email := range []string{"ada@example.test", "bob@example.test"} {
		code, stdout, stderr := runCmdEnv(t, t.Context(), env{stdin: strings.NewReader("violet otter balances 42 teacups\n"), environ: environ},
			"admin", "create", "-email", email, "-name", email, "-password-stdin")
		if code != exitOK {
			t.Fatalf("create %s: %s\n%s", email, stdout, stderr)
		}
	}
	code, stdout, stderr = runCmd(t, t.Context(), environ, "audit", "verify")
	if code != exitOK || !strings.Contains(stdout, "OK: 2 events verified") || !strings.Contains(stdout, "head hash: ") ||
		!strings.Contains(stdout, "key "+audit.KeyID([]byte(audittest.Key))+": 2 events") {
		t.Fatalf("verify: code=%d\n%s\n%s", code, stdout, stderr)
	}

	// Anchors: the printed one, and an anchor file as the admin
	// downloads it.
	anchorLine := lineAfter(t, stdout, "anchor: ")
	anchor := strings.Fields(anchorLine)[0]
	if !strings.HasPrefix(anchor, "2:") {
		t.Fatalf("anchor line = %q", anchorLine)
	}
	app, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()
	if _, err := db.EnsureInstance(t.Context(), store.New(app)); err != nil {
		t.Fatal(err)
	}
	current, err := audit.CurrentAnchor(t.Context(), app, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	file := writeAnchorFile(t, current)
	code, stdout, stderr = runCmd(t, t.Context(), environ, "audit", "verify", "-anchor", anchor, "-anchor-file", file)
	if code != exitOK || !strings.Contains(stdout, "anchors matched: 2") {
		t.Fatalf("verify with anchors: code=%d\n%s\n%s", code, stdout, stderr)
	}
	foreign := current
	if foreign.InstanceID, err = id.New(); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCmd(t, t.Context(), environ, "audit", "verify", "-anchor-file", writeAnchorFile(t, foreign))
	if code != exitUsage || !strings.Contains(stderr, "not to this one") {
		t.Errorf("anchor of another installation: code=%d\n%s", code, stderr)
	}
	if code, _, stderr := runCmd(t, t.Context(), environ, "audit", "verify", "-anchor", "2:nothex"); code != exitUsage || !strings.Contains(stderr, "64 hexadecimal") {
		t.Errorf("malformed anchor: code=%d\n%s", code, stderr)
	}

	// Root deletes the newest event and rewinds the head: the chain alone
	// verifies, the anchor does not.
	root := mysqlServer.Root(t)
	for _, stmt := range []string{
		"DROP TRIGGER `" + cfg.Name + "`.tr_audit_events_no_delete",
		"DELETE FROM `" + cfg.Name + "`.audit_events WHERE seq = 2",
		"UPDATE `" + cfg.Name + "`.audit_chain_head h JOIN `" + cfg.Name + "`.audit_events e ON e.seq = 1 SET h.seq = 1, h.hash = e.hash",
	} {
		if _, err := root.ExecContext(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	if code, stdout, stderr := runCmd(t, t.Context(), environ, "audit", "verify"); code != exitOK {
		t.Fatalf("truncated chain without anchor: code=%d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = runCmd(t, t.Context(), environ, "audit", "verify", "-anchor-file", file)
	if code != exitTampered || !strings.Contains(stdout, "broken at seq 2") || !strings.Contains(stdout, "deleted from the end") {
		t.Errorf("truncated chain against the anchor: code=%d\n%s\n%s", code, stdout, stderr)
	}

	// Root can disable the trigger; the chain still exposes the change.
	for _, stmt := range []string{
		"DROP TRIGGER `" + cfg.Name + "`.tr_audit_events_no_update",
		"UPDATE `" + cfg.Name + "`.audit_events SET client_ip = '203.0.113.66' WHERE seq = 1",
	} {
		if _, err := root.ExecContext(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr = runCmd(t, t.Context(), environ, "audit", "verify")
	if code != exitTampered || !strings.Contains(stdout, "broken at seq 1") || !strings.Contains(stdout, "hash mismatch") {
		t.Errorf("verify after tampering: code=%d\n%s\n%s", code, stdout, stderr)
	}
	assertNoSecrets(t, cfg, stdout, stderr)
}

// lineAfter returns the rest of the first output line that starts with
// prefix.
func lineAfter(t *testing.T, out, prefix string) string {
	t.Helper()
	for line := range strings.SplitSeq(out, "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			return rest
		}
	}
	t.Fatalf("no %q line in:\n%s", prefix, out)
	return ""
}

func writeAnchorFile(t *testing.T, a audit.Anchor) string {
	t.Helper()
	// The anchor file format, as the admin anchor download writes it.
	b, err := json.Marshal(map[string]any{
		"format": audit.AnchorFormat, "instance_id": a.InstanceID.String(), "seq": a.Seq,
		"hash": hex.EncodeToString(a.Hash), "recorded_at": a.RecordedAt.UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "anchor.json")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// TestRetentionPlan: `pentmax retention plan` reads the plan with the
// server's configuration; the plan itself is covered by the lifecycle
// integration tests.
func TestRetentionPlan(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	environ := environFor(t, cfg)
	if code, stdout, stderr := runCmd(t, t.Context(), environ, "migrate", "up"); code != exitOK {
		t.Fatalf("migrate up: %s\n%s", stdout, stderr)
	}
	code, stdout, stderr := runCmd(t, t.Context(), environ, "retention", "plan")
	if code != exitOK || !strings.Contains(stdout, "Retention: 180 days") || !strings.Contains(stdout, "Nothing is due within 30 days.") {
		t.Fatalf("plan: code=%d\n%s\n%s", code, stdout, stderr)
	}
	off := append(slices.Clone(environ), "PENTMAX_RETENTION_EVIDENCE_DAYS=0")
	code, stdout, stderr = runCmd(t, t.Context(), off, "retention", "plan")
	if code != exitOK || !strings.Contains(stdout, "automatic purge is off") {
		t.Fatalf("plan with retention 0: code=%d\n%s\n%s", code, stdout, stderr)
	}
	dry := append(slices.Clone(environ), "PENTMAX_RETENTION_DRY_RUN=true")
	if code, stdout, _ := runCmd(t, t.Context(), dry, "retention", "plan"); code != exitOK || !strings.Contains(stdout, "dry run") {
		t.Errorf("plan in a dry run: code=%d\n%s", code, stdout)
	}
	assertNoSecrets(t, cfg, stdout, stderr)
}

// TestStorageCommands: status and rewrap run against the schema with the
// server's configuration; rotation with files is covered by the attachments
// integration tests.
func TestStorageCommands(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	environ := environFor(t, cfg)
	if code, stdout, stderr := runCmd(t, t.Context(), environ, "migrate", "up"); code != exitOK {
		t.Fatalf("migrate up: %s\n%s", stdout, stderr)
	}
	kid := storage.KeyID(mustStorageKey(t))

	code, stdout, stderr := runCmd(t, t.Context(), environ, "storage", "status")
	if code != exitOK || !strings.Contains(stdout, kid) || !strings.Contains(stdout, "CURRENT") {
		t.Fatalf("status: code=%d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = runCmd(t, t.Context(), environ, "storage", "rewrap")
	if code != exitOK || !strings.Contains(stdout, "rewrapped: 0 files") {
		t.Fatalf("rewrap: code=%d\n%s\n%s", code, stdout, stderr)
	}
	if code, _, _ := runCmd(t, t.Context(), environ, "storage", "status", "extra"); code != exitUsage {
		t.Errorf("unexpected argument: code=%d", code)
	}
	if strings.Contains(stdout+stderr, validStorageKey) {
		t.Error("storage key leaked into output")
	}
	assertNoSecrets(t, cfg, stdout, stderr)
}

// validMFAKey is the MFA key of the CLI integration tests (32 bytes,
// base64url).
const validMFAKey = "q2Vh0fYc3mXr8LkTzP1wNb6uJdG4sEoA7iRyHx9tCvM" // Test fixture. gitleaks:allow

const validVaultKey = "f1Lip3g4f2gLJf3X9_t5Po6fG35l53bw4N1MF81AMfY" // Test fixture. gitleaks:allow

// TestMFACommands: `pentmax mfa status` fails while second factors depend
// on a key that is not configured; `admin mfa-reset` removes the factors of
// a user and revokes the sessions; `mfa rewrap` runs; all audited.
func TestMFACommands(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	environ := environFor(t, cfg)
	if code, stdout, stderr := runCmd(t, t.Context(), environ, "migrate", "up"); code != exitOK {
		t.Fatalf("migrate up: %s\n%s", stdout, stderr)
	}
	code, stdout, stderr := runCmdEnv(t, t.Context(), env{stdin: strings.NewReader("violet otter balances 42 teacups\n"), environ: environ},
		"admin", "create", "-email", "ada@example.test", "-name", "Ada", "-password-stdin")
	if code != exitOK {
		t.Fatalf("create: %s\n%s", stdout, stderr)
	}
	pool, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	var uid id.ID
	if err := pool.QueryRowContext(t.Context(), "SELECT id FROM users WHERE email = 'ada@example.test'").Scan(&uid); err != nil {
		t.Fatal(err)
	}
	// A factor sealed with a key that is not configured.
	dbtest.AddMFAFactor(t, pool, uid)

	code, stdout, stderr = runCmd(t, t.Context(), environ, "mfa", "status")
	if code != exitError || !strings.Contains(stdout, "0000000000000000") || !strings.Contains(stderr, "PENTMAX_MFA_KEYS_FILE") {
		t.Fatalf("status with an unknown key: code=%d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, _ = runCmd(t, t.Context(), environ, "admin", "list")
	if code != exitOK || strings.Contains(stdout, "no second factor") {
		t.Errorf("list: code=%d\n%s", code, stdout)
	}

	code, stdout, stderr = runCmd(t, t.Context(), environ, "admin", "mfa-reset", "-email", "ada@example.test")
	if code != exitOK || !strings.Contains(stdout, "second factors of ada@example.test removed") {
		t.Fatalf("mfa-reset: code=%d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, _ = runCmd(t, t.Context(), environ, "admin", "list")
	if code != exitOK || !strings.Contains(stdout, "no second factor") {
		t.Errorf("list after reset: code=%d\n%s", code, stdout)
	}
	code, stdout, stderr = runCmd(t, t.Context(), environ, "mfa", "rewrap")
	if code != exitOK || !strings.Contains(stdout, "rewrapped: 0 TOTP secrets, 0 security keys") {
		t.Fatalf("rewrap: code=%d\n%s\n%s", code, stdout, stderr)
	}
	if code, _, _ := runCmd(t, t.Context(), environ, "mfa", "status", "extra"); code != exitUsage {
		t.Errorf("unexpected argument: code=%d", code)
	}

	var actions []string
	for _, r := range audittest.Records(t, pool) {
		actions = append(actions, r.Action)
		if r.Action == audit.ActionUserMFAReset && !strings.Contains(r.Details, `"totp":"1"`) {
			t.Errorf("reset details = %s", r.Details)
		}
	}
	if got, want := strings.Join(actions, ","), "user.create,user.mfa_reset,mfa.rewrap"; got != want {
		t.Errorf("audited actions = %s, want %s", got, want)
	}
	if strings.Contains(stdout+stderr, validMFAKey) {
		t.Error("MFA key leaked into output")
	}
	assertNoSecrets(t, cfg, stdout, stderr)
}

func TestRemoveCommand(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	environ := environFor(t, cfg)
	if code, stdout, stderr := runCmd(t, t.Context(), environ, "migrate", "up"); code != exitOK {
		t.Fatalf("migrate up: %s\n%s", stdout, stderr)
	}
	code, stdout, stderr := runCmdEnv(t, t.Context(), env{stdin: strings.NewReader("violet otter balances 42 teacups\n"), environ: environ},
		"admin", "create", "-email", "bob@example.test", "-name", "Bob Builder", "-role", "pentester", "-password-stdin")
	if code != exitOK {
		t.Fatalf("create: %s\n%s", stdout, stderr)
	}
	if code, _, _ := runCmd(t, t.Context(), environ, "admin", "remove", "-email", "bob@example.test"); code != exitUsage {
		t.Errorf("remove without -yes: code=%d", code)
	}
	code, _, stderr = runCmd(t, t.Context(), environ, "admin", "remove", "-email", "bob@example.test", "-yes")
	if code != exitError || !strings.Contains(stderr, "deactivate it first") {
		t.Fatalf("remove active: code=%d\n%s", code, stderr)
	}

	pool, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	if _, err := pool.ExecContext(t.Context(), "UPDATE users SET deactivated_at = NOW(6) WHERE email = 'bob@example.test'"); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCmd(t, t.Context(), environ, "admin", "remove", "-email", "bob@example.test", "-yes")
	if code != exitOK || !strings.Contains(stdout, "@removed.invalid") {
		t.Fatalf("remove: code=%d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, _ = runCmd(t, t.Context(), environ, "admin", "list")
	if code != exitOK || strings.Contains(stdout, "bob@example.test") || strings.Contains(stdout, "Bob Builder") ||
		!strings.Contains(stdout, "Removed user") || !strings.Contains(stdout, "removed") {
		t.Errorf("list after removal: code=%d\n%s", code, stdout)
	}
	// The address is free again; the removed row keeps its ID for the audit
	// chain, which still verifies.
	if code, _, _ := runCmd(t, t.Context(), environ, "admin", "remove", "-email", "bob@example.test", "-yes"); code != exitError {
		t.Errorf("second removal: code=%d", code)
	}
	code, stdout, stderr = runCmd(t, t.Context(), environ, "audit", "verify")
	if code != exitOK || !strings.Contains(stdout, "OK: ") {
		t.Fatalf("verify after removal: code=%d\n%s\n%s", code, stdout, stderr)
	}
	var actions []string
	for _, r := range audittest.Records(t, pool) {
		actions = append(actions, r.Action)
		if strings.Contains(r.Details, "bob") || strings.Contains(r.Details, "Bob") {
			t.Errorf("audit details hold personal data: %s", r.Details)
		}
	}
	if got, want := strings.Join(actions, ","), "user.create,user.remove,user.remove"; got != want {
		t.Errorf("audited actions = %s, want %s", got, want)
	}
}

func mustStorageKey(t *testing.T) []byte {
	t.Helper()
	k, err := base64.RawURLEncoding.DecodeString(validStorageKey)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
