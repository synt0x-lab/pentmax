//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// scanUser is an account of the security scans (scripts/zapscan).
// The Playwright users must keep enrolling their second factor at the first
// sign-in, so the scans get their own accounts.
type scanUser struct {
	key, email, name string
	role             identity.Role
}

// Test fixture data, not access decisions.
var scanUsers = []scanUser{
	{"admin", "zap.admin@example.test", "Zap Admin", identity.RoleAdmin},                 // nosemgrep: pentmax.go.permission-check-outside-policy
	{"pentester", "zap.pentester@example.test", "Zap Pentester", identity.RolePentester}, // nosemgrep: pentmax.go.permission-check-outside-policy
	{"client", "zap.client@example.test", "Zap Client", identity.RoleClient},             // nosemgrep: pentmax.go.permission-check-outside-policy
}

// seedScanSessions creates the scan accounts, each with a second factor
// (its secret is never used) and a full session, and writes the session
// tokens to file as {"admin": TOKEN, ...} with mode 0600, together with the
// ID of the portal account's client ("client_id"). Test-only: a
// throw-away database, no password, no sign-in.
func seedScanSessions(ctx context.Context, cfg config.Database, file string) error {
	pool, err := db.Open(ctx, cfg, db.RoleApp, nil)
	if err != nil {
		return err
	}
	defer func() { _ = pool.Close() }()
	q := store.New(pool)
	sessions := session.NewManager(pool, session.Config{IdleTimeout: 12 * time.Hour, AbsoluteTimeout: 12 * time.Hour}, nil)
	tokens := map[string]string{}
	for _, u := range scanUsers {
		uid, err := id.New()
		if err != nil {
			return err
		}
		if err := q.CreateUser(ctx, store.CreateUserParams{
			// Test fixture data, not an access decision.
			ID: uid, Email: u.email, DisplayName: u.name, Role: string(u.role), // nosemgrep: pentmax.go.permission-check-outside-policy
		}); err != nil {
			return fmt.Errorf("%s: %w", u.email, err)
		}
		if u.role == identity.RoleClient { // nosemgrep: pentmax.go.permission-check-outside-policy
			cid, err := dbtest.LinkPortalUser(ctx, pool, uid)
			if err != nil {
				return fmt.Errorf("%s: %w", u.email, err)
			}
			// The client of the portal account, for the scan's seed data.
			tokens["client_id"] = cid.String()
		}
		if _, err := pool.ExecContext(ctx,
			"INSERT INTO mfa_totp (user_id, key_id, secret_sealed, last_step, created_at) VALUES (?, '0000000000000000', ?, 0, UTC_TIMESTAMP(6))",
			uid, make([]byte, 48)); err != nil {
			return fmt.Errorf("%s: second factor: %w", u.email, err)
		}
		token, err := sessions.Create(ctx, q, uid, session.Full(time.Now()), session.Meta{ClientIP: "127.0.0.1", UserAgent: "zapscan"})
		if err != nil {
			return fmt.Errorf("%s: session: %w", u.email, err)
		}
		tokens[u.key] = token
	}
	b, err := json.Marshal(tokens)
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0o600)
}
