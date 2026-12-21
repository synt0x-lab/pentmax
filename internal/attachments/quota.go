package attachments

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// QuotaError means an upload would make the engagement store more than
// uploads.engagement_quota_bytes. Used counts the stored files
// and the space reserved by other running uploads.
type QuotaError struct {
	Used, Needed, Quota int64
}

func (e *QuotaError) Error() string {
	return "the engagement's storage quota would be exceeded: " + strconv.FormatInt(e.Used, 10) + " + " +
		strconv.FormatInt(e.Needed, 10) + " > " + strconv.FormatInt(e.Quota, 10)
}

// Usage is the storage of an engagement.
type Usage struct {
	// Used is the size of the stored files, previews included.
	Used int64
	// Reserved is promised to uploads that are still running.
	Reserved int64
	// Quota is uploads.engagement_quota_bytes.
	Quota int64
	// MaxFile is uploads.max_bytes.
	MaxFile int64
}

// Storage returns the storage usage of an engagement within the scope.
func (s *Service) Storage(ctx context.Context, sc policy.InternalScope, eid id.ID) (Usage, error) {
	r, err := s.q.GetEngagementStorage(ctx, store.GetEngagementStorageParams{
		Now: s.now().UTC(), ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Usage{}, ErrNotFound
		}
		return Usage{}, fmt.Errorf("reading storage usage: %w", err)
	}
	return Usage{Used: r.UsedBytes, Reserved: r.ReservedBytes, Quota: s.quota, MaxFile: s.maxBytes}, nil
}

// reservation is the space promised to one running upload.
type reservation struct {
	id    id.ID
	eid   id.ID
	bytes int64
}

// checkQuota fails unless the engagement has room for needed more bytes,
// counting stored files and the unexpired reservations other than
// exclude. The engagement must be locked in q's transaction.
func (s *Service) checkQuota(ctx context.Context, q *store.Queries, eid, exclude id.ID, needed int64) error {
	used, err := q.SumEngagementStorage(ctx, store.SumEngagementStorageParams{
		EngagementID: eid, Now: s.now().UTC(), ExcludeReservation: exclude,
	})
	if err != nil {
		return fmt.Errorf("summing storage: %w", err)
	}
	if used+needed > s.quota {
		return &QuotaError{Used: used, Needed: needed, Quota: s.quota}
	}
	return nil
}

// reserve promises size bytes of the engagement's quota to an upload
// before its body is read. check runs under the engagement lock first
// (owner and file count). Concurrent uploads serialize on the lock, so
// together they cannot exceed the quota. frozenOK accepts a closed or
// cancelled engagement (lockEngagementIn).
func (s *Service) reserve(ctx context.Context, sc policy.InternalScope, eid id.ID, size int64, frozenOK bool,
	check func(q *store.Queries) error,
) (*reservation, error) {
	rid, err := id.New()
	if err != nil {
		return nil, err
	}
	err = s.inTx(ctx, func(q *store.Queries, _ func(audit.Event)) error {
		if err := lockEngagementIn(ctx, q, sc, eid, frozenOK); err != nil {
			return err
		}
		if err := check(q); err != nil {
			return err
		}
		// rid is not inserted yet: excluding it excludes nothing.
		if err := s.checkQuota(ctx, q, eid, rid, size); err != nil {
			return err
		}
		return q.CreateUploadReservation(ctx, store.CreateUploadReservationParams{
			ID: rid, EngagementID: eid,
			Bytes:     uint64(size), //nolint:gosec // G115: 0 <= size <= maxBytes, checked by the caller.
			ExpiresAt: s.now().UTC().Add(s.reservationTTL),
		})
	})
	if err != nil {
		return nil, err
	}
	return &reservation{id: rid, eid: eid, bytes: size}, nil
}

// grow extends a reservation by more bytes (an evidence preview), under
// the engagement lock and the quota.
func (s *Service) grow(ctx context.Context, sc policy.InternalScope, res *reservation, more int64) error {
	total := res.bytes + more
	err := s.inTx(ctx, func(q *store.Queries, _ func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, res.eid); err != nil {
			return err
		}
		if err := s.checkQuota(ctx, q, res.eid, res.id, total); err != nil {
			return err
		}
		n, err := q.UpdateUploadReservation(ctx, store.UpdateUploadReservationParams{
			Bytes: uint64(total), //nolint:gosec // G115: non-negative sizes below the quota.
			ID:    res.id, EngagementID: res.eid,
		})
		if err != nil {
			return fmt.Errorf("growing reservation: %w", err)
		}
		if n == 0 {
			// Expired and swept: the upload took longer than allowed.
			return errReservationLost
		}
		return nil
	})
	if err == nil {
		res.bytes = total
	}
	return err
}

var errReservationLost = errors.New("attachments: the upload's reservation expired")

// release removes a reservation after its upload ended, whatever the
// outcome; a committed upload removed it already in its transaction.
// Failures are logged: an expired reservation stops counting anyway.
func (s *Service) release(ctx context.Context, res *reservation) {
	if res == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := s.q.DeleteUploadReservation(ctx, res.id); err != nil {
		s.log.WarnContext(ctx, "removing upload reservation failed; it expires", slog.String("reservation", res.id.String()),
			slog.String("error", err.Error()))
	}
}

// settle turns the reservation into stored files within the committing
// transaction: the reservation is removed and the quota checked once more
// for what is actually stored.
func (s *Service) settle(ctx context.Context, q *store.Queries, res *reservation, stored int64) error {
	if err := q.DeleteUploadReservation(ctx, res.id); err != nil {
		return fmt.Errorf("removing reservation: %w", err)
	}
	return s.checkQuota(ctx, q, res.eid, res.id, stored)
}

// SweepReservations deletes expired reservations (uploads that crashed or
// outlived uploads.timeout). They stopped counting when they expired.
func (s *Service) SweepReservations(ctx context.Context) (int64, error) {
	n, err := s.q.DeleteExpiredUploadReservations(ctx, s.now().UTC())
	if err != nil {
		return 0, fmt.Errorf("deleting expired reservations: %w", err)
	}
	return n, nil
}

// ReservationTTL is how long a reservation counts: longer than any upload
// may take (uploads.timeout for the transfer, plus the wait for a preview
// and the commit).
func ReservationTTL(uploadTimeout time.Duration) time.Duration {
	return uploadTimeout + RenderWait + 10*time.Minute
}
