//go:build integration

package db_test

import (
	"fmt"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// TestStmtCache runs one sqlc INSERT many times through the cache: every
// row arrives, the rows go with the transaction, and each statement was
// prepared once (the server counts the prepares of this connection).
func TestStmtCache(t *testing.T) {
	t.Parallel()
	pool := mysqlServer.AppDB(t)
	ctx := t.Context()

	conn, err := pool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	prepares := func() int {
		var name string
		var n int
		if err := conn.QueryRowContext(ctx, "SHOW SESSION STATUS LIKE 'Com_stmt_prepare'").Scan(&name, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	count := func() int {
		var n int
		if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE email LIKE 'stmtcache-%'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := prepares()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	c := db.NewStmtCache(tx)
	q := store.New(c)
	const rows = 50
	for i := range rows {
		uid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := q.CreateUser(ctx, store.CreateUserParams{
			ID: uid, Email: fmt.Sprintf("stmtcache-%d@example.test", i), DisplayName: "probe", Role: "pentester",
		}); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 { // a query is prepared once as well
		var inTx int
		if err := c.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE email LIKE ?", "stmtcache-%").Scan(&inTx); err != nil {
			t.Fatal(err)
		}
		if inTx != rows {
			t.Errorf("%d rows in the transaction, want %d", inTx, rows)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Errorf("%d rows after the rollback", n)
	}
	// The INSERT and the SELECT were prepared once each; the probes on the
	// connection without placeholders use the text protocol.
	if got := prepares() - before; got != 2 {
		t.Errorf("%d statements prepared, want 2", got)
	}
}
