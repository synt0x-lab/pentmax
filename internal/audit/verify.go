package audit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/synt0x-lab/pentmax/internal/db/store"
)

// verifyPage is the number of events read per query.
const verifyPage = 1000

// ChainError reports where and why the chain is broken.
type ChainError struct {
	// Seq is the first position that failed (0 for the head itself).
	Seq    uint64
	Reason string
}

func (e *ChainError) Error() string {
	if e.Seq == 0 {
		return "audit chain broken: " + e.Reason
	}
	return fmt.Sprintf("audit chain broken at seq %d: %s", e.Seq, e.Reason)
}

// VerifyResult summarizes a successful verification.
type VerifyResult struct {
	// Events is the number of events verified (the chain up to the head as
	// it was when verification started).
	Events uint64
	// HeadHash is the hash of the last verified event (hex), suitable for
	// recording elsewhere as an anchor.
	HeadHash string
	// KeyIDs counts the verified events per signing key.
	KeyIDs map[string]uint64
	// Anchors is the number of given anchors the chain matched (two anchors
	// of the same position count twice).
	Anchors int
}

// Head returns the verified head as an anchor ("SEQ:HASH"), "" for an empty
// chain.
func (r VerifyResult) Head() string {
	if r.Events == 0 {
		return ""
	}
	return fmt.Sprintf("%d:%s", r.Events, r.HeadHash)
}

// Verify checks the whole chain: gap-free sequence from 1, each prev_hash
// equal to the previous hash, each HMAC valid under a known key, the last
// event equal to the head, and no event beyond the head.
//
// It also requires the chain to hold every anchor (none may be given): the
// event at each anchor's position must have the anchor's hash, and the
// chain must reach every anchored position. An anchor beyond the head means
// events were deleted from the end and the head was rewound; a different
// hash means the chain was rewritten from there. Anchors of another
// installation are the caller's to refuse.
//
// It reads the head first and verifies up to it, so it can run while the
// server appends: events committed later are not part of this run. Errors
// other than *ChainError are operational (database unavailable).
func Verify(ctx context.Context, db *sql.DB, keys *Keyring, anchors []Anchor) (VerifyResult, error) {
	res := VerifyResult{KeyIDs: map[string]uint64{}}
	headSeq, headHash, err := readHead(ctx, db)
	if err != nil {
		return res, err
	}
	// An anchor the head does not reach fails before the walk: it is the
	// truncation the chain alone cannot show.
	want := make(map[uint64][]byte, len(anchors))
	given := make(map[uint64]int, len(anchors))
	for _, a := range anchors {
		given[a.Seq]++
		if a.Seq > headSeq {
			return res, &ChainError{Seq: a.Seq, Reason: fmt.Sprintf(
				"an anchor records event %d, but the chain ends at %d: events were deleted from the end and the head was rewound",
				a.Seq, headSeq)}
		}
		if prev, dup := want[a.Seq]; dup && !bytes.Equal(prev, a.Hash) {
			return res, fmt.Errorf("two anchors for event %d disagree", a.Seq)
		}
		want[a.Seq] = a.Hash
	}

	prevSeq, prevHash := uint64(0), zeroHash
	for prevSeq < headSeq {
		recs, err := ReadRecords(ctx, db, prevSeq, verifyPage)
		if err != nil {
			return res, err
		}
		if len(recs) == 0 {
			return res, &ChainError{Seq: prevSeq + 1, Reason: fmt.Sprintf(
				"events %d–%d are missing (the head is at %d): deleted from the end", prevSeq+1, headSeq, headSeq)}
		}
		for i := range recs {
			r := &recs[i]
			if r.Seq > headSeq {
				break
			}
			if r.Seq != prevSeq+1 {
				return res, &ChainError{Seq: prevSeq + 1, Reason: fmt.Sprintf("missing; the next event is %d (deleted)", r.Seq)}
			}
			if !bytes.Equal(r.PrevHash, prevHash) {
				return res, &ChainError{Seq: r.Seq, Reason: "prev_hash does not match the previous event (removed, inserted or reordered events)"}
			}
			if r.invalid != "" {
				return res, &ChainError{Seq: r.Seq, Reason: r.invalid}
			}
			if err := keys.check(r); err != nil {
				return res, &ChainError{Seq: r.Seq, Reason: err.Error()}
			}
			if h, ok := want[r.Seq]; ok {
				if !bytes.Equal(h, r.Hash) {
					return res, &ChainError{Seq: r.Seq, Reason: "the event differs from the recorded anchor: the chain was rewritten from here"}
				}
				res.Anchors += given[r.Seq]
			}
			res.Events++
			res.KeyIDs[r.KeyID]++
			prevSeq, prevHash = r.Seq, r.Hash
		}
	}
	if !bytes.Equal(prevHash, headHash) {
		return res, &ChainError{Reason: fmt.Sprintf("the head (seq %d) does not match the last event", headSeq)}
	}

	// Rows the writer did not chain (inserted directly after the head).
	// Re-read the head: the server may have appended in the meantime.
	maxSeq, err := store.New(db).GetLastAuditSeq(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		maxSeq, err = 0, nil
	}
	if err != nil {
		return res, fmt.Errorf("reading audit events: %w", err)
	}
	headSeq2, _, err := readHead(ctx, db)
	if err != nil {
		return res, err
	}
	if maxSeq > headSeq2 {
		return res, &ChainError{Seq: headSeq2 + 1, Reason: "events exist beyond the chain head (inserted outside the audit writer)"}
	}
	res.HeadHash = hex.EncodeToString(prevHash)
	return res, nil
}

func readHead(ctx context.Context, db *sql.DB) (uint64, []byte, error) {
	head, err := store.New(db).GetAuditChainHead(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, &ChainError{Reason: errNoHead.Error()}
	}
	if err != nil {
		return 0, nil, fmt.Errorf("reading audit chain head: %w", err)
	}
	return head.Seq, head.Hash, nil
}
