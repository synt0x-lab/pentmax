package db

import (
	"context"
	"database/sql"
	"errors"
)

// StmtCache runs the statements of one transaction like the transaction
// itself, except that every query text is prepared once and the prepared
// statement is reused. It is for transactions that run the same statements
// many times: a checklist of several hundred items, a scope or tool import,
// the findings of a report version.
//
// Why: the driver uses server-side placeholders only (driverConfig), so
// every statement with arguments is prepared, executed and closed. The
// close is sent without waiting for an answer and is directly followed by
// the next prepare; behind a forwarding hop without TCP_NODELAY (Docker
// Desktop's port forwarding) the two small packets meet Nagle's algorithm
// and a delayed ACK, about 40-50 ms per statement. A statement prepared
// once needs one round trip per execution.
//
// It is safe for one goroutine, like the transaction. Close releases the
// prepared statements; the transaction's end releases them as well.
type StmtCache struct {
	tx    *sql.Tx
	stmts map[string]*sql.Stmt
}

// NewStmtCache returns a cache over tx.
func NewStmtCache(tx *sql.Tx) *StmtCache {
	return &StmtCache{tx: tx, stmts: map[string]*sql.Stmt{}}
}

func (c *StmtCache) stmt(ctx context.Context, query string) (*sql.Stmt, error) {
	if s, ok := c.stmts[query]; ok {
		return s, nil
	}
	s, err := c.tx.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	c.stmts[query] = s
	return s, nil
}

// ExecContext runs query with the statement prepared for it.
func (c *StmtCache) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	s, err := c.stmt(ctx, query) //nolint:sqlclosecheck // Cached for the transaction; Close releases it.
	if err != nil {
		return nil, err
	}
	return s.ExecContext(ctx, args...)
}

// QueryContext runs query with the statement prepared for it.
func (c *StmtCache) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	s, err := c.stmt(ctx, query) //nolint:sqlclosecheck // Cached for the transaction; Close releases it.
	if err != nil {
		return nil, err
	}
	return s.QueryContext(ctx, args...)
}

// QueryRowContext runs query with the statement prepared for it. A query
// that cannot be prepared runs on the transaction, whose Row then carries
// the error.
func (c *StmtCache) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	s, err := c.stmt(ctx, query) //nolint:sqlclosecheck // Cached for the transaction; Close releases it.
	if err != nil {
		return c.tx.QueryRowContext(ctx, query, args...)
	}
	return s.QueryRowContext(ctx, args...)
}

// PrepareContext prepares a statement on the transaction.
func (c *StmtCache) PrepareContext(ctx context.Context, query string) (*sql.Stmt, error) {
	return c.tx.PrepareContext(ctx, query)
}

// Close releases the prepared statements.
func (c *StmtCache) Close() error {
	var errs []error
	for q, s := range c.stmts {
		errs = append(errs, s.Close())
		delete(c.stmts, q)
	}
	return errors.Join(errs...)
}
