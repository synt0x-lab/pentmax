//go:build integration

package dbtest

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/synt0x-lab/pentmax/internal/id"
)

// LinkPortalUser makes the portal account userID belong to a new client:
// it creates a client and a contact with the account's e-mail address and
// links the contact to the account. Pentmax creates such links
// only through portal invitations; tests and the end-to-end server
// use this fixture instead. It returns the client's ID.
func LinkPortalUser(ctx context.Context, db *sql.DB, userID id.ID) (id.ID, error) {
	var email string
	if err := db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, userID).Scan(&email); err != nil {
		return id.ID{}, fmt.Errorf("reading portal user: %w", err)
	}
	cid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	kid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return id.ID{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO clients (id, name, notes) VALUES (?, ?, '')`, cid, "Client of "+email); err != nil {
		return id.ID{}, fmt.Errorf("creating fixture client: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO client_contacts (id, client_id, name, email, notes, user_id) VALUES (?, ?, ?, ?, '', ?)`,
		kid, cid, email, email, userID); err != nil {
		return id.ID{}, fmt.Errorf("creating fixture contact: %w", err)
	}
	return cid, tx.Commit()
}
