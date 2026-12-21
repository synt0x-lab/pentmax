package vault

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"

	"github.com/synt0x-lab/pentmax/internal/db/store"
)

// KeyCount is the number of data keys one vault key wraps.
type KeyCount struct {
	KeyID      string
	Sealed     int64
	Configured bool
	Current    bool
}

// KeyStatus counts the wrapped data keys per vault key (`pentmax vault
// status`).
func (s *Service) KeyStatus(ctx context.Context) ([]KeyCount, error) {
	rows, err := s.q.CountVaultByKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("counting vault secrets: %w", err)
	}
	out := make([]KeyCount, 0, len(rows)+1)
	seenCurrent := false
	for _, r := range rows {
		kid := r.KeyID.String
		out = append(out, KeyCount{KeyID: kid, Sealed: r.Sealed, Configured: s.keys.Has(kid), Current: kid == s.keys.CurrentKeyID()})
		seenCurrent = seenCurrent || kid == s.keys.CurrentKeyID()
	}
	if !seenCurrent {
		out = append(out, KeyCount{KeyID: s.keys.CurrentKeyID(), Configured: true, Current: true})
	}
	return out, nil
}

// RewrapResult counts what Rewrap changed.
type RewrapResult struct {
	Rewrapped int
	// Failed data keys could not be unwrapped (key missing or data damaged).
	Failed int
}

// rewrapBatch is the number of rows read per query.
const rewrapBatch = 200

// Rewrap moves every data key to the current vault key, so that older keys
// can be removed from vault.keys. The secrets themselves are not decrypted.
// A row changed concurrently (a new secret, a shred) is left alone: it no
// longer needs the old key, or is picked up by the next run.
func (s *Service) Rewrap(ctx context.Context) (RewrapResult, error) {
	var res RewrapResult
	after := "" // hex of the last ID read
	for {
		rows, err := s.q.ListVaultKeysAfter(ctx, store.ListVaultKeysAfterParams{
			CurrentKeyID: sqlString(s.keys.CurrentKeyID()), AfterHex: after, Limit: rewrapBatch,
		})
		if err != nil {
			return res, fmt.Errorf("listing vault keys: %w", err)
		}
		for _, r := range rows {
			after = hex.EncodeToString(r.ID[:])
			wrapped, err := s.keys.rewrap(r.ID, r.EngagementID, []byte(r.WrappedKey.String), r.KeyID.String)
			if err != nil {
				res.Failed++
				continue
			}
			n, err := s.q.RewrapVaultKey(ctx, store.RewrapVaultKeyParams{
				WrappedKey: bytesValue(wrapped), KeyID: sqlString(s.keys.CurrentKeyID()),
				ID: r.ID, OldKeyID: r.KeyID, OldWrappedKey: r.WrappedKey,
			})
			if err != nil {
				return res, fmt.Errorf("storing rewrapped key: %w", err)
			}
			res.Rewrapped += int(n)
		}
		if len(rows) < rewrapBatch {
			return res, nil
		}
	}
}

func sqlString(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }
