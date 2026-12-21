package db

import (
	"context"
	"fmt"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// Instance is the identity of this Pentmax installation.
type Instance struct {
	ID        id.ID
	CreatedAt time.Time
}

// EnsureInstance returns the installation identity, creating it on first
// use. Concurrent callers all receive the same identity.
func EnsureInstance(ctx context.Context, q *store.Queries) (Instance, error) {
	candidate, err := id.New()
	if err != nil {
		return Instance{}, err
	}
	if err := q.CreateInstance(ctx, candidate); err != nil {
		return Instance{}, fmt.Errorf("creating instance identity: %w", err)
	}
	row, err := q.GetInstance(ctx)
	if err != nil {
		return Instance{}, fmt.Errorf("reading instance identity: %w", err)
	}
	return Instance{ID: row.ID, CreatedAt: row.CreatedAt}, nil
}
