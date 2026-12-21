package attachments

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

// rewrapBatch is the number of files rewrapped per transaction.
const rewrapBatch = 100

// SweepOrphans removes blobs that no file refers to and that are older
// than olderThan: blobs of uploads whose metadata never committed, of files
// whose deletion could not remove the blob, and of engagements deleted
// with their files (the foreign key cascade cannot reach the backend). The
// grace period must exceed the longest upload, so that a blob whose upload
// is about to commit is never removed. A database error stops the sweep
// without removing anything further.
func (s *Service) SweepOrphans(ctx context.Context, olderThan time.Time) (int, error) {
	removed := 0
	err := s.backend.List(ctx, olderThan, func(o storage.Object) error {
		if !o.ModTime.Before(olderThan) {
			return nil
		}
		fid, ok := idFromKey(o.Key)
		if !ok {
			return nil // not a blob of ours
		}
		n, err := s.q.AttachmentExists(ctx, fid)
		if err != nil {
			return fmt.Errorf("checking blob %s: %w", o.Key, err)
		}
		if n > 0 {
			return nil
		}
		if err := s.backend.Delete(ctx, o.Key); err != nil {
			return err
		}
		removed++
		return nil
	})
	return removed, err
}

// RunSweeper calls SweepOrphans (with the given grace period) and
// SweepReservations every interval until ctx ends.
func (s *Service) RunSweeper(ctx context.Context, interval, grace time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := s.SweepOrphans(ctx, time.Now().Add(-grace))
			switch {
			case err != nil && ctx.Err() == nil:
				s.log.ErrorContext(ctx, "orphan blob sweep failed", slog.Int("removed", n), slog.String("error", err.Error()))
			case n > 0:
				s.log.InfoContext(ctx, "orphan blobs removed", slog.Int("removed", n))
			}
			r, err := s.SweepReservations(ctx)
			switch {
			case err != nil && ctx.Err() == nil:
				s.log.ErrorContext(ctx, "upload reservation sweep failed", slog.String("error", err.Error()))
			case r > 0:
				s.log.InfoContext(ctx, "expired upload reservations removed", slog.Int64("removed", r))
			}
		}
	}
}

func idFromKey(key string) (id.ID, bool) {
	if !storage.ValidKey(key) {
		return id.ID{}, false
	}
	b, err := hex.DecodeString(key)
	if err != nil {
		return id.ID{}, false
	}
	fid, err := id.FromBytes(b)
	return fid, err == nil
}

// Rewrap moves the data keys of all files to the current key-encryption
// key, in batches, each committed with an audit event. It stops at the
// first key it cannot unwrap (a key missing from the ring): files are never
// skipped silently.
func (s *Service) Rewrap(ctx context.Context, a audit.Actor) (int, error) {
	current := s.keys.CurrentKeyID()
	total := 0
	for {
		rows, err := s.q.ListAttachmentsToRewrap(ctx, store.ListAttachmentsToRewrapParams{CurrentKeyID: current, Limit: rewrapBatch})
		if err != nil {
			return total, fmt.Errorf("listing files: %w", err)
		}
		if len(rows) == 0 {
			return total, nil
		}
		n := 0
		err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
			for _, r := range rows {
				dek, err := s.keys.Unwrap(r.KeyID, r.WrappedDek, r.ID[:])
				if err != nil {
					return fmt.Errorf("file %s (key %s): %w", r.ID, r.KeyID, err)
				}
				wrapped, err := s.keys.Wrap(dek, r.ID[:])
				clear(dek)
				if err != nil {
					return err
				}
				// The old key ID guards against a concurrent rewrap.
				done, err := q.UpdateAttachmentKey(ctx, store.UpdateAttachmentKeyParams{
					NewKeyID: current, WrappedDek: wrapped, ID: r.ID, OldKeyID: r.KeyID,
				})
				if err != nil {
					return fmt.Errorf("updating file %s: %w", r.ID, err)
				}
				n += int(done)
			}
			record(a.Event(audit.ActionStorageRewrap, audit.OutcomeSuccess, id.ID{}, map[string]string{
				"key_id": current, "files": strconv.Itoa(n),
			}))
			return nil
		})
		if err != nil {
			return total, err
		}
		total += n
	}
}

// KeyUsage is the number of files whose data keys a key-encryption key
// wraps.
type KeyUsage struct {
	KeyID      string
	Files      int64
	Configured bool
	Current    bool
}

// KeyUsage reports which key-encryption keys are in use, so that operators
// know when an old key may be removed from storage.keys.
func (s *Service) KeyUsage(ctx context.Context) ([]KeyUsage, error) {
	rows, err := s.q.CountAttachmentsByKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("counting files per key: %w", err)
	}
	out := make([]KeyUsage, 0, len(rows)+1)
	seenCurrent := false
	for _, r := range rows {
		cur := r.KeyID == s.keys.CurrentKeyID()
		seenCurrent = seenCurrent || cur
		out = append(out, KeyUsage{KeyID: r.KeyID, Files: r.N, Configured: s.keys.Has(r.KeyID), Current: cur})
	}
	if !seenCurrent {
		out = append(out, KeyUsage{KeyID: s.keys.CurrentKeyID(), Configured: true, Current: true})
	}
	return out, nil
}
