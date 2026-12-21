package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, keySize) }

func mustID(t *testing.T) id.ID {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSealOpen(t *testing.T) {
	t.Parallel()
	old, err := NewKeyring(key(1))
	if err != nil {
		t.Fatal(err)
	}
	vid, eid := mustID(t), mustID(t)
	secret := []byte("correct horse battery staple\n-----BEGIN KEY-----")
	s, err := old.seal(vid, eid, secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.WrappedKey) != WrappedKeySize || bytes.Contains(s.Secret, secret[:10]) || s.KeyID != KeyID(key(1)) {
		t.Fatalf("sealed = %d-byte key, id %s", len(s.WrappedKey), s.KeyID)
	}
	got, err := old.open(vid, eid, s)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open = %q, %v", got, err)
	}

	// Bound to the entry and to the engagement.
	if _, err := old.open(mustID(t), eid, s); !errors.Is(err, ErrDecrypt) {
		t.Errorf("other entry: %v", err)
	}
	if _, err := old.open(vid, mustID(t), s); !errors.Is(err, ErrDecrypt) {
		t.Errorf("other engagement: %v", err)
	}
	// Another entry's wrapped key does not open this secret.
	other, _ := old.seal(vid, eid, []byte("x"))
	if _, err := old.open(vid, eid, sealed{Secret: s.Secret, WrappedKey: other.WrappedKey, KeyID: s.KeyID}); !errors.Is(err, ErrDecrypt) {
		t.Errorf("swapped data key: %v", err)
	}
	tampered := bytes.Clone(s.Secret)
	tampered[len(tampered)-1] ^= 1
	if _, err := old.open(vid, eid, sealed{Secret: tampered, WrappedKey: s.WrappedKey, KeyID: s.KeyID}); !errors.Is(err, ErrDecrypt) {
		t.Errorf("tampered: %v", err)
	}
	// Two seals of the same value differ (fresh data key and nonces).
	again, _ := old.seal(vid, eid, secret)
	if bytes.Equal(again.Secret, s.Secret) || bytes.Equal(again.WrappedKey, s.WrappedKey) {
		t.Error("sealing is deterministic")
	}

	// Rotation: a ring with a new current key still opens; rewrap moves the
	// data key; a ring without the old key fails with ErrUnknownKey.
	both, err := NewKeyring(key(1), key(2))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := both.open(vid, eid, s); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open with the old key in the ring = %v", err)
	}
	wrapped, err := both.rewrap(vid, eid, s.WrappedKey, s.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	onlyNew, _ := NewKeyring(key(2))
	if _, err := onlyNew.open(vid, eid, s); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("missing old key: %v", err)
	}
	if got, err := onlyNew.open(vid, eid, sealed{Secret: s.Secret, WrappedKey: wrapped, KeyID: onlyNew.CurrentKeyID()}); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("after rewrap = %q, %v", got, err)
	}

	if _, err := NewKeyring(key(1), key(1)); err == nil {
		t.Error("duplicate key accepted")
	}
	if _, err := NewKeyring([]byte("short")); err == nil {
		t.Error("short key accepted")
	}
}

// A revealed secret stays redacted in every textual form but Reveal.
func TestSecretIsRedacted(t *testing.T) {
	t.Parallel()
	const canary = "canary-7f3a9c"
	s := config.NewSecret(canary)
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "secret", s, "entry", struct{ S config.Secret }{s})
	j, _ := json.Marshal(map[string]any{"s": s})
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x", s, s, s, s, s, s), log.String(), string(j)} {
		if strings.Contains(out, canary) {
			t.Errorf("secret leaked: %s", out)
		}
	}
	if s.Reveal() != canary {
		t.Error("Reveal")
	}
}

func TestClean(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	s := &Service{now: func() time.Time { return now }}
	secret := config.NewSecret("pa55 word ")
	ok := Input{Label: " Admin account ", Kind: "password", Username: "admin", Target: "https://app.test/", Secret: &secret}
	in, err := s.clean(ok, true)
	if err != nil || in.Label != "Admin account" || in.Secret.Reveal() != "pa55 word " {
		t.Fatalf("clean = %+v, %v", in, err)
	}
	soon, past, late := now.Add(time.Hour), now.Add(-time.Second), now.Add(MaxLifetime+time.Second)
	empty, nul, huge := config.NewSecret(""), config.NewSecret("a\x00b"), config.NewSecret(strings.Repeat("x", MaxSecretBytes+1))
	bad := string([]byte{0xff})
	for _, c := range []struct {
		name   string
		change func(*Input)
		create bool
		field  string
		reason string
	}{
		{"no label", func(i *Input) { i.Label = "  " }, true, "label", ReasonRequired},
		{"long label", func(i *Input) { i.Label = strings.Repeat("a", MaxLabel+1) }, true, "label", ReasonTooLong},
		{"label line break", func(i *Input) { i.Label = "a\nb" }, true, "label", ReasonInvalid},
		{"kind", func(i *Input) { i.Kind = "token" }, true, "kind", ReasonInvalid},
		{"bidi username", func(i *Input) { i.Username = "adm\u202ein" }, true, "username", ReasonInvalid},
		{"no secret on create", func(i *Input) { i.Secret = nil }, true, "secret", ReasonRequired},
		{"empty secret", func(i *Input) { i.Secret = &empty }, false, "secret", ReasonRequired},
		{"NUL in secret", func(i *Input) { i.Secret = &nul }, true, "secret", ReasonInvalid},
		{"binary secret", func(i *Input) { b := config.NewSecret(bad); i.Secret = &b }, true, "secret", ReasonInvalid},
		{"huge secret", func(i *Input) { i.Secret = &huge }, true, "secret", ReasonTooLong},
		{"past expiry", func(i *Input) { i.ExpiresAt = &past }, true, "expires_at", ReasonPast},
		{"late expiry", func(i *Input) { i.ExpiresAt = &late }, true, "expires_at", ReasonTooLate},
	} {
		in := ok
		c.change(&in)
		_, err := s.clean(in, c.create)
		var ie *InputError
		if !errors.As(err, &ie) || ie.Field != c.field || ie.Reason != c.reason {
			t.Errorf("%s: %v, want %s/%s", c.name, err, c.field, c.reason)
		}
		// The error never carries the secret.
		if err != nil && in.Secret != nil && in.Secret.Reveal() != "" && strings.Contains(err.Error(), in.Secret.Reveal()) {
			t.Errorf("%s: error contains the secret", c.name)
		}
	}
	// A change without a secret keeps the stored one.
	keep := ok
	keep.Secret = nil
	keep.ExpiresAt = &soon
	if _, err := s.clean(keep, false); err != nil {
		t.Errorf("change without secret: %v", err)
	}
}
