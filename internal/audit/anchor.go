package audit

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// Anchors: a position of the chain and its hash, kept
// somewhere the database root cannot reach. Verification against an anchor
// detects what the chain alone cannot: the newest events deleted and the
// head rewound.

// AnchorFormat names the anchor file format.
const AnchorFormat = "pentmax-audit-anchor/1"

// CheckpointInterval is how often the server writes the chain head to the
// application log, with or without new events.
const CheckpointInterval = 24 * time.Hour

// Anchor is a recorded chain position.
type Anchor struct {
	// Seq is the position (1 or more).
	Seq uint64
	// Hash is the event's hash, 32 bytes.
	Hash []byte
	// InstanceID is the installation the anchor belongs to; zero when the
	// anchor was typed on the command line.
	InstanceID id.ID
	// RecordedAt is when the anchor was read; zero when typed.
	RecordedAt time.Time
}

// String is the SEQ:HASH form accepted by `audit verify -anchor`.
func (a Anchor) String() string {
	return strconv.FormatUint(a.Seq, 10) + ":" + hex.EncodeToString(a.Hash)
}

// ParseAnchor parses SEQ:HASH (decimal position, 64 hex digits).
func ParseAnchor(s string) (Anchor, error) {
	seqText, hashText, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok {
		return Anchor{}, errors.New("an anchor is SEQ:HASH")
	}
	seq, err := strconv.ParseUint(seqText, 10, 64)
	if err != nil || seq == 0 {
		return Anchor{}, errors.New("the anchor's position must be a number of 1 or more")
	}
	h, err := hex.DecodeString(strings.ToLower(hashText))
	if err != nil || len(h) != 32 {
		return Anchor{}, errors.New("the anchor's hash must be 64 hexadecimal digits")
	}
	return Anchor{Seq: seq, Hash: h}, nil
}

// anchorFile is the JSON form of an anchor (the admin download).
type anchorFile struct {
	Format     string    `json:"format"`
	InstanceID string    `json:"instance_id"`
	Seq        uint64    `json:"seq"`
	Hash       string    `json:"hash"`
	RecordedAt time.Time `json:"recorded_at"`
}

// maxAnchorFile bounds an anchor file; a real one is about 200 bytes.
const maxAnchorFile = 4096

// ParseAnchorFile decodes an anchor file.
func ParseAnchorFile(b []byte) (Anchor, error) {
	if len(b) > maxAnchorFile {
		return Anchor{}, errors.New("not an anchor file: too large")
	}
	var f anchorFile
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Format != AnchorFormat {
		return Anchor{}, fmt.Errorf("not an anchor file (format %q expected)", AnchorFormat)
	}
	a, err := ParseAnchor(fmt.Sprintf("%d:%s", f.Seq, f.Hash))
	if err != nil {
		return Anchor{}, err
	}
	if err := a.InstanceID.UnmarshalText([]byte(f.InstanceID)); err != nil || a.InstanceID.IsZero() {
		return Anchor{}, errors.New("the anchor file has no valid instance_id")
	}
	a.RecordedAt = f.RecordedAt
	return a, nil
}

// CurrentAnchor reads the chain head as an anchor of the installation. With
// no events yet, Seq is 0 and there is nothing to anchor.
func CurrentAnchor(ctx context.Context, db *sql.DB, now time.Time) (Anchor, error) {
	q := store.New(db)
	inst, err := q.GetInstance(ctx)
	if err != nil {
		return Anchor{}, fmt.Errorf("reading instance identity: %w", err)
	}
	head, err := q.GetAuditChainHead(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return Anchor{}, errNoHead
	}
	if err != nil {
		return Anchor{}, fmt.Errorf("reading audit chain head: %w", err)
	}
	return Anchor{Seq: head.Seq, Hash: head.Hash, InstanceID: inst.ID, RecordedAt: now.UTC()}, nil
}

// Anchor returns the current chain head as an anchor (admin download).
func (l *Log) Anchor(ctx context.Context) (Anchor, error) {
	return CurrentAnchor(ctx, l.db, l.now())
}

// Checkpoint writes the chain head to the application log as an anchor
// ("audit checkpoint"), whether or not events were added since the last
// one, so that a log shipper keeps a dated anchor off the host every day.
// It is written whatever audit.forward says: it holds a position and a
// hash, nothing about any event.
func (l *Log) Checkpoint(ctx context.Context) error {
	a, err := l.Anchor(ctx)
	if err != nil {
		return err
	}
	l.log.LogAttrs(ctx, slog.LevelInfo, "audit checkpoint",
		slog.Bool("audit_checkpoint", true),
		slog.Uint64("seq", a.Seq),
		slog.String("hash", hex.EncodeToString(a.Hash)),
		slog.String("anchor", a.String()),
		slog.String("instance_id", a.InstanceID.String()),
	)
	return nil
}

// RunCheckpoints writes a checkpoint at start and then every interval until
// ctx ends. A failed checkpoint is logged; the next one is tried on time.
func (l *Log) RunCheckpoints(ctx context.Context, interval time.Duration) {
	write := func() {
		if err := l.Checkpoint(ctx); err != nil && ctx.Err() == nil {
			l.log.WarnContext(ctx, "audit checkpoint failed", slog.String("error", err.Error()))
		}
	}
	write()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			write()
		}
	}
}
