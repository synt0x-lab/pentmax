// Package audittest builds real, database-backed audit logs for tests and
// reads their events back. Tests use the real chain instead of fakes so that
// every flow they cover also exercises the transactional audit write.
package audittest

import (
	"context"
	"database/sql"
	"log/slog"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
)

// Key is the HMAC key of test chains: a test fixture, not a secret. It is
// random-looking because configuration loading rejects guessable keys.
const Key = "Tb4Xq9Lm2Vr7Kd1Hz5Nc8Wf3Pj6Ys0Ue4Ga9Mo" // Test fixture. gitleaks:allow

// Keyring returns a keyring holding Key.
func Keyring(tb testing.TB) *audit.Keyring {
	tb.Helper()
	k, err := audit.NewKeyring([]byte(Key))
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

// New returns an audit log on db signed with Key. Forwarded events and
// write failures go to log (nil: discarded); now may be nil.
func New(tb testing.TB, db *sql.DB, log *slog.Logger, now func() time.Time) *audit.Log {
	tb.Helper()
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return audit.New(audit.Options{DB: db, Keys: Keyring(tb), Log: log, Forward: true, Now: now})
}

// Records returns every stored record in chain order.
func Records(tb testing.TB, db *sql.DB) []audit.Record {
	tb.Helper()
	var out []audit.Record
	after := uint64(0)
	for {
		recs, err := audit.ReadRecords(context.Background(), db, after, 1000)
		if err != nil {
			tb.Fatal(err)
		}
		if len(recs) == 0 {
			return out
		}
		out = append(out, recs...)
		after = recs[len(recs)-1].Seq
	}
}

// Events returns every stored event in chain order.
func Events(tb testing.TB, db *sql.DB) []audit.Event {
	tb.Helper()
	recs := Records(tb, db)
	out := make([]audit.Event, 0, len(recs))
	for _, r := range recs {
		out = append(out, ToEvent(r))
	}
	return out
}

// ToEvent converts a stored record back to the event that produced it.
func ToEvent(r audit.Record) audit.Event {
	return audit.Event{
		Action: r.Action, Outcome: r.Outcome, Source: r.Source,
		ActorID: r.ActorID, TargetID: r.TargetID, ClientIP: r.ClientIP, Details: r.DetailsMap(),
	}
}

// Find returns the latest stored event with action and outcome.
func Find(tb testing.TB, db *sql.DB, action, outcome string) (audit.Event, bool) {
	tb.Helper()
	events := Events(tb, db)
	for i := len(events) - 1; i >= 0; i-- {
		if e := events[i]; e.Action == action && e.Outcome == outcome {
			return e, true
		}
	}
	return audit.Event{}, false
}

// Verify fails the test unless the chain on db verifies.
func Verify(tb testing.TB, db *sql.DB) audit.VerifyResult {
	tb.Helper()
	res, err := audit.Verify(context.Background(), db, Keyring(tb), nil)
	if err != nil {
		tb.Fatalf("audit chain does not verify: %v", err)
	}
	return res
}
