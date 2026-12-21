package mfa

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/db/store"
)

// mysqlDuplicateEntry is ER_DUP_ENTRY.
const mysqlDuplicateEntry = 1062

func isDuplicate(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == mysqlDuplicateEntry
}

// KeyCount is the number of sealed values of one key.
type KeyCount struct {
	KeyID      string
	Sealed     int64
	Configured bool
	Current    bool
}

// KeyStatus counts the sealed values per key (`pentmax mfa status`).
func (s *Service) KeyStatus(ctx context.Context) ([]KeyCount, error) {
	rows, err := s.q.CountMFAByKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("counting sealed values: %w", err)
	}
	out := make([]KeyCount, 0, len(rows)+1)
	seenCurrent := false
	for _, r := range rows {
		out = append(out, KeyCount{
			KeyID: r.KeyID, Sealed: r.Sealed, Configured: s.keys.Has(r.KeyID), Current: r.KeyID == s.keys.CurrentKeyID(),
		})
		seenCurrent = seenCurrent || r.KeyID == s.keys.CurrentKeyID()
	}
	if !seenCurrent {
		out = append(out, KeyCount{KeyID: s.keys.CurrentKeyID(), Configured: true, Current: true})
	}
	return out, nil
}

// RewrapResult counts what Rewrap changed.
type RewrapResult struct {
	TOTP     int
	WebAuthn int
	// Discarded pending TOTP setups (users start them again).
	Discarded int64
	// Failed values could not be opened (key missing or data damaged).
	Failed int
}

// rewrapBatch is the number of rows read per query.
const rewrapBatch = 200

// Rewrap re-seals every TOTP secret and credential record that is not
// sealed with the current key, so older keys can be removed from mfa.keys.
// A value whose key is not configured, or that fails to open, is counted
// as failed and left as it is.
func (s *Service) Rewrap(ctx context.Context) (RewrapResult, error) {
	var r RewrapResult
	cur := s.keys.CurrentKeyID()
	var err error
	if r.Discarded, err = s.q.DeleteTOTPEnrolmentsNotSealedWith(ctx, cur); err != nil {
		return r, fmt.Errorf("discarding TOTP setups: %w", err)
	}

	skip := map[string]bool{}
	for {
		rows, err := s.q.ListTOTPNotSealedWith(ctx, store.ListTOTPNotSealedWithParams{KeyID: cur, Limit: rewrapBatch})
		if err != nil {
			return r, fmt.Errorf("listing TOTP secrets: %w", err)
		}
		progress := false
		for _, row := range rows {
			if skip[string(row.UserID[:])] {
				continue
			}
			secret, err := s.keys.open(row.KeyID, row.SecretSealed, totpAAD(row.UserID))
			if err != nil {
				skip[string(row.UserID[:])] = true
				r.Failed++
				continue
			}
			sealed, kid := s.keys.seal(secret, totpAAD(row.UserID))
			n, err := s.q.ResealTOTP(ctx, store.ResealTOTPParams{
				NewKeyID: kid, SecretSealed: sealed, UserID: row.UserID, OldKeyID: row.KeyID,
			})
			if err != nil {
				return r, fmt.Errorf("re-sealing TOTP secret: %w", err)
			}
			r.TOTP += int(n)
			progress = true
		}
		if !progress {
			break
		}
	}

	skip = map[string]bool{}
	for {
		rows, err := s.q.ListWebAuthnNotSealedWith(ctx, store.ListWebAuthnNotSealedWithParams{KeyID: cur, Limit: rewrapBatch})
		if err != nil {
			return r, fmt.Errorf("listing security keys: %w", err)
		}
		progress := false
		for _, row := range rows {
			if skip[string(row.ID[:])] {
				continue
			}
			c, err := s.openCredential(row.ID, row.UserID, row.KeyID, row.RecordSealed)
			if err != nil {
				skip[string(row.ID[:])] = true
				r.Failed++
				continue
			}
			sealed, kid, err := s.sealCredential(row.ID, row.UserID, &c)
			if err != nil {
				return r, err
			}
			n, err := s.q.ResealWebAuthnCredential(ctx, store.ResealWebAuthnCredentialParams{
				NewKeyID: kid, RecordSealed: sealed, ID: row.ID, OldKeyID: row.KeyID,
			})
			if err != nil {
				return r, fmt.Errorf("re-sealing security key: %w", err)
			}
			r.WebAuthn += int(n)
			progress = true
		}
		if !progress {
			break
		}
	}
	return r, nil
}
