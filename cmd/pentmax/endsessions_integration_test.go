//go:build integration

package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// TestEndSessionsCommand covers the emergency stop of the hardening guide: one
// account's sessions (and tokens), then everyone's; other accounts and
// passwords are untouched; every run is audited with its counts.
func TestEndSessionsCommand(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	environ := environFor(t, cfg)
	if code, stdout, stderr := runCmd(t, t.Context(), environ, "migrate", "up"); code != exitOK {
		t.Fatalf("migrate up: %s\n%s", stdout, stderr)
	}
	for _, email := range []string{"ada@example.test", "bob@example.test"} {
		code, stdout, stderr := runCmdEnv(t, t.Context(), env{stdin: strings.NewReader("violet otter balances 42 teacups\n"), environ: environ},
			"admin", "create", "-email", email, "-name", email, "-password-stdin")
		if code != exitOK {
			t.Fatalf("create %s: %s\n%s", email, stdout, stderr)
		}
	}
	pool, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	q := store.New(pool)
	ada, bob := userID(t, pool, "ada@example.test"), userID(t, pool, "bob@example.test")
	for _, uid := range []id.ID{ada, ada, bob, bob} {
		addSession(t, pool, q, uid)
		addToken(t, q, uid)
	}

	// One account, with its tokens.
	code, stdout, stderr := runCmd(t, t.Context(), environ, "admin", "end-sessions", "-email", "ada@example.test", "-tokens")
	if code != exitOK || !strings.Contains(stdout, "ended 2 sessions of ada@example.test; revoked 2 API tokens") {
		t.Fatalf("end-sessions -email: code=%d\n%s\n%s", code, stdout, stderr)
	}
	assertCounts(t, pool, ada, 0, 0)
	assertCounts(t, pool, bob, 2, 2)

	// Everyone, sessions only: the tokens stay.
	code, stdout, stderr = runCmd(t, t.Context(), environ, "admin", "end-sessions", "-all", "-yes")
	if code != exitOK || !strings.Contains(stdout, "ended 2 sessions of every account") || strings.Contains(stdout, "API tokens") {
		t.Fatalf("end-sessions -all: code=%d\n%s\n%s", code, stdout, stderr)
	}
	assertCounts(t, pool, bob, 0, 2)

	// Everyone, with tokens.
	code, stdout, stderr = runCmd(t, t.Context(), environ, "admin", "end-sessions", "-all", "-tokens", "-yes")
	if code != exitOK || !strings.Contains(stdout, "ended 0 sessions of every account; revoked 2 API tokens") {
		t.Fatalf("end-sessions -all -tokens: code=%d\n%s\n%s", code, stdout, stderr)
	}
	assertCounts(t, pool, bob, 0, 0)

	// An unknown address changes nothing and is reported.
	code, _, stderr = runCmd(t, t.Context(), environ, "admin", "end-sessions", "-email", "nobody@example.test")
	if code != exitError || !strings.Contains(stderr, "no user with this e-mail address") {
		t.Errorf("unknown address: code=%d\n%s", code, stderr)
	}

	// The password still works: the accounts were signed out, not locked.
	var hasPassword bool
	if err := pool.QueryRowContext(t.Context(), "SELECT password_hash IS NOT NULL FROM users WHERE id = ?", ada).Scan(&hasPassword); err != nil || !hasPassword {
		t.Errorf("password of ada: %v, %v", hasPassword, err)
	}

	var got []string
	for _, r := range audittest.Records(t, pool) {
		switch r.Action {
		case audit.ActionUserEndSessions:
			got = append(got, r.Action+" "+r.Details)
			if r.TargetID != ada || r.Source != audit.SourceCLI {
				t.Errorf("end_sessions target %s source %s", r.TargetID, r.Source)
			}
		case audit.ActionUserEndAllSessions:
			got = append(got, r.Action+" "+r.Details)
			if !r.TargetID.IsZero() {
				t.Errorf("end_all_sessions has a target: %s", r.TargetID)
			}
		}
	}
	want := []string{
		`user.end_sessions {"sessions_revoked":"2","tokens_revoked":"2"}`,
		`user.end_all_sessions {"sessions_revoked":"2"}`,
		`user.end_all_sessions {"sessions_revoked":"0","tokens_revoked":"2"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func userID(t *testing.T, pool *sql.DB, email string) id.ID {
	t.Helper()
	var uid id.ID
	if err := pool.QueryRowContext(t.Context(), "SELECT id FROM users WHERE email = ?", email).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	return uid
}

func addSession(t *testing.T, pool *sql.DB, q *store.Queries, uid id.ID) {
	t.Helper()
	m := session.NewManager(pool, session.Config{IdleTimeout: time.Hour, AbsoluteTimeout: time.Hour}, nil)
	if _, err := m.Create(context.WithoutCancel(t.Context()), q, uid, session.Full(time.Now()), session.Meta{ClientIP: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
}

func addToken(t *testing.T, q *store.Queries, uid id.ID) {
	t.Helper()
	tid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(tid.String()))
	now := time.Now().UTC()
	if err := q.CreateAPIToken(t.Context(), store.CreateAPITokenParams{
		ID: tid, UserID: uid, TokenHash: hash[:], Name: "t", Scope: string(identity.TokenRead),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

func assertCounts(t *testing.T, pool *sql.DB, uid id.ID, sessions, tokens int) {
	t.Helper()
	var s, k int
	if err := pool.QueryRowContext(t.Context(),
		"SELECT (SELECT COUNT(*) FROM sessions WHERE user_id = ?), (SELECT COUNT(*) FROM api_tokens WHERE user_id = ?)", uid, uid).Scan(&s, &k); err != nil {
		t.Fatal(err)
	}
	if s != sessions || k != tokens {
		t.Errorf("user %s: %d sessions, %d tokens; want %d, %d", uid, s, k, sessions, tokens)
	}
}
