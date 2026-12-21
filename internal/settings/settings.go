// Package settings manages the organization settings that admins change at
// run time. Static configuration (file and
// environment) is the config package's; these settings live in the
// database, take If-Match like every other object and every change is
// audited. The only setting so far is review.required.
package settings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// ErrVersionMismatch means the settings changed since the caller read them.
var ErrVersionMismatch = errors.New("the settings were changed in the meantime")

// Ref names a user.
type Ref struct {
	ID   id.ID
	Name string
}

// Settings are the organization settings.
type Settings struct {
	// ReviewRequired is review.required: findings become final only through
	// the approval of a user who did not change their content.
	ReviewRequired bool
	Version        uint32
	// UpdatedBy is nil until an admin first changes the settings.
	UpdatedBy *Ref
	UpdatedAt time.Time
}

// Input replaces the settings.
type Input struct {
	ReviewRequired bool
}

// Service reads and changes the settings.
type Service struct {
	q     *store.Queries
	audit audit.Auditor
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
}

// New returns a settings service.
func New(o Options) *Service {
	return &Service{q: store.New(o.DB), audit: o.Audit}
}

// Get returns the settings. Every internal user may read them: they decide
// how findings are finalized.
func (s *Service) Get(ctx context.Context) (Settings, error) {
	return get(ctx, s.q)
}

func get(ctx context.Context, q *store.Queries) (Settings, error) {
	r, err := q.GetSettings(ctx)
	if err != nil {
		// The row is created by the migration; its absence is a broken schema.
		return Settings{}, fmt.Errorf("reading organization settings: %w", err)
	}
	out := Settings{ReviewRequired: r.ReviewRequired, Version: r.Version, UpdatedAt: r.UpdatedAt}
	if r.UpdatedBy.Valid {
		out.UpdatedBy = &Ref{ID: r.UpdatedBy.ID, Name: r.UpdaterName.String}
	}
	return out, nil
}

// Update replaces the settings last read at version. Who may do so is the
// route's concern (admins, after a recent re-authentication). A change is
// audited with the setting's name and new value: settings are not personal
// or client data.
func (s *Service) Update(ctx context.Context, a audit.Actor, version uint32, in Input) (Settings, error) {
	var out Settings
	err := s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		q := s.q.WithTx(tx)
		cur, err := q.LockSettings(ctx)
		if err != nil {
			return fmt.Errorf("locking organization settings: %w", err)
		}
		if cur.Version != version {
			return ErrVersionMismatch
		}
		if cur.ReviewRequired != in.ReviewRequired {
			if err := q.UpdateSettings(ctx, store.UpdateSettingsParams{
				ReviewRequired: in.ReviewRequired, UpdatedBy: id.NullID{ID: a.UserID, Valid: true},
			}); err != nil {
				return fmt.Errorf("updating organization settings: %w", err)
			}
			// The settings have no ID of their own: the event has no target.
			record(a.Event(audit.ActionSettingsUpdate, audit.OutcomeSuccess, id.ID{}, map[string]string{
				"changed": "review_required", "review_required": strconv.FormatBool(in.ReviewRequired),
			}))
		}
		out, err = get(ctx, q)
		return err
	})
	return out, err
}
