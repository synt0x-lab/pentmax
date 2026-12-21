package audit

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
)

const (
	keyA = "unit-test-audit-key-A-not-a-secret-000000" // gitleaks:allow
	keyB = "unit-test-audit-key-B-not-a-secret-111111" // gitleaks:allow
)

func keyring(t *testing.T, keys ...string) *Keyring {
	t.Helper()
	raw := make([][]byte, 0, len(keys))
	for _, k := range keys {
		raw = append(raw, []byte(k))
	}
	k, err := NewKeyring(raw...)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sampleRecord(t *testing.T) Record {
	t.Helper()
	actor, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	r, err := newRecord(Event{
		Action: ActionUserCreate, Outcome: OutcomeSuccess, Source: SourceCLI, ActorID: actor,
		ClientIP: "198.51.100.1", Details: map[string]string{"role": "admin", "a": "1"},
	}, time.Date(2026, 11, 15, 9, 30, 0, 123456789, time.FixedZone("CET", 3600)), "req-1")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestNewKeyring(t *testing.T) {
	t.Parallel()

	k := keyring(t, keyA, keyB)
	if k.CurrentKeyID() != KeyID([]byte(keyB)) {
		t.Error("the last key does not sign")
	}
	if !k.Has(KeyID([]byte(keyA))) || k.Has("0000000000000000") {
		t.Error("Has is wrong")
	}
	if len(k.CurrentKeyID()) != 16 || strings.Contains(k.CurrentKeyID(), keyB) {
		t.Errorf("key ID %q", k.CurrentKeyID())
	}
	for name, keys := range map[string][][]byte{
		"none":      nil,
		"short":     {[]byte("short")},
		"duplicate": {[]byte(keyA), []byte(keyA)},
	} {
		if _, err := NewKeyring(keys...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyringFromConfig(t *testing.T) {
	t.Parallel()

	// Configured keys must also pass the secret strength checks.
	const cfgA, cfgB = "Hq8Vz3Kd7Rw1Tn5Bx9Mf2Lc6Pj4Ys0Ga8Ue3Wo", "Zr5Nk9Qd2Hv7Bm4Xt1Lf8Jc3Wp6Ys0Ge5Ua9Ki" // gitleaks:allow
	k, err := KeyringFromConfig(config.NewSecret(cfgA + "\r\n" + cfgB))
	if err != nil {
		t.Fatal(err)
	}
	if k.CurrentKeyID() != KeyID([]byte(cfgB)) || !k.Has(KeyID([]byte(cfgA))) {
		t.Error("keys not loaded in order")
	}
	_, err = KeyringFromConfig(config.NewSecret(cfgA + "\n\n" + cfgB))
	if err == nil || strings.Contains(err.Error(), cfgA) {
		t.Errorf("empty line: %v", err)
	}
}

func TestNewRecord(t *testing.T) {
	t.Parallel()

	r := sampleRecord(t)
	if r.OccurredAt.Location() != time.UTC || r.OccurredAt.Nanosecond() != 123456000 {
		t.Errorf("time not normalized to UTC microseconds: %v", r.OccurredAt)
	}
	if r.Details != `{"a":"1","role":"admin"}` {
		t.Errorf("details not canonical: %s", r.Details)
	}
	if def, _ := newRecord(Event{Action: "x", Outcome: OutcomeFailure}, time.Now(), ""); def.Source != SourceHTTP || def.Details != "{}" {
		t.Errorf("defaults: %+v", def)
	}
	if long, _ := newRecord(Event{Action: "x", Outcome: OutcomeFailure}, time.Now(), strings.Repeat("r", 65)); long.RequestID != "" {
		t.Error("over-long request ID kept")
	}

	for name, e := range map[string]Event{
		"no action":     {Outcome: OutcomeSuccess},
		"long action":   {Action: strings.Repeat("a", 65), Outcome: OutcomeSuccess},
		"bad outcome":   {Action: "x", Outcome: "maybe"},
		"bad source":    {Action: "x", Outcome: OutcomeSuccess, Source: "cron"},
		"long address":  {Action: "x", Outcome: OutcomeSuccess, ClientIP: strings.Repeat("1", 46)},
		"huge details":  {Action: "x", Outcome: OutcomeSuccess, Details: map[string]string{"k": strings.Repeat("v", maxDetailsBytes)}},
		"invalid UTF-8": {Action: "x\xff", Outcome: OutcomeSuccess},
	} {
		if _, err := newRecord(e, time.Now(), ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestCanonicalCoversEveryField: changing any hashed field changes the
// encoding, and shifting bytes between adjacent fields does too.
func TestCanonicalCoversEveryField(t *testing.T) {
	t.Parallel()

	k := keyring(t, keyA)
	base := sampleRecord(t)
	k.seal(&base, 41, bytes.Repeat([]byte{7}, 32))
	other, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(r *Record){
		"seq":        func(r *Record) { r.Seq++ },
		"time":       func(r *Record) { r.OccurredAt = r.OccurredAt.Add(time.Microsecond) },
		"action":     func(r *Record) { r.Action = ActionUserUpdate },
		"outcome":    func(r *Record) { r.Outcome = OutcomeDenied },
		"source":     func(r *Record) { r.Source = SourceHTTP },
		"actor":      func(r *Record) { r.ActorID = other },
		"no actor":   func(r *Record) { r.ActorID = id.ID{} },
		"target":     func(r *Record) { r.TargetID = other },
		"client IP":  func(r *Record) { r.ClientIP = "198.51.100.2" },
		"request ID": func(r *Record) { r.RequestID = "req-2" },
		"details":    func(r *Record) { r.Details = `{"a":"1","role":"pentester"}` },
		"key ID":     func(r *Record) { r.KeyID = KeyID([]byte(keyB)) },
		"prev hash":  func(r *Record) { r.PrevHash = bytes.Repeat([]byte{8}, 32) },
		"field shift": func(r *Record) {
			r.ClientIP, r.RequestID = r.ClientIP+r.RequestID[:1], r.RequestID[1:]
		},
	}
	if err := k.check(&base); err != nil {
		t.Fatalf("sealed record does not check: %v", err)
	}
	for name, mutate := range mutations {
		r := base
		mutate(&r)
		if bytes.Equal(r.canonical(), base.canonical()) {
			t.Errorf("%s: canonical encoding unchanged", name)
		}
		if err := k.check(&r); err == nil {
			t.Errorf("%s: altered record still checks", name)
		}
	}
}

func TestSealChainsAndRotates(t *testing.T) {
	t.Parallel()

	old := keyring(t, keyA)
	first := sampleRecord(t)
	old.seal(&first, 0, zeroHash)
	if first.Seq != 1 || !bytes.Equal(first.PrevHash, zeroHash) || len(first.Hash) != 32 {
		t.Fatalf("genesis record = %+v", first)
	}

	rotated := keyring(t, keyA, keyB)
	second := sampleRecord(t)
	rotated.seal(&second, first.Seq, first.Hash)
	if second.Seq != 2 || !bytes.Equal(second.PrevHash, first.Hash) || second.KeyID != KeyID([]byte(keyB)) {
		t.Fatalf("second record = %+v", second)
	}
	// After rotation both events verify; without the old key the first does not.
	for _, r := range []*Record{&first, &second} {
		if err := rotated.check(r); err != nil {
			t.Errorf("seq %d: %v", r.Seq, err)
		}
	}
	if err := keyring(t, keyB).check(&first); err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Errorf("old event with removed key: %v", err)
	}
	// A different key with the same ID cannot exist in practice; a wrong key
	// under a matching ID must still fail.
	forged := first
	forged.Hash = mac([]byte(keyB), forged.canonical())
	if err := old.check(&forged); err == nil {
		t.Error("record signed with another key checks")
	}
}

func TestDetailsMap(t *testing.T) {
	t.Parallel()

	r := sampleRecord(t)
	if m := r.DetailsMap(); m["role"] != "admin" || m["a"] != "1" || len(m) != 2 {
		t.Errorf("DetailsMap = %v", m)
	}
	if m := (Record{Details: "not json"}).DetailsMap(); len(m) != 0 {
		t.Errorf("invalid JSON = %v", m)
	}
}
