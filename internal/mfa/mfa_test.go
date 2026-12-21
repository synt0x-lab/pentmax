package mfa

import (
	"bytes"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/id"
)

// TestHOTPVectors checks RFC 4226 Appendix D.
func TestHOTPVectors(t *testing.T) {
	t.Parallel()

	secret := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := hotp(secret, uint64(i), 6); got != w {
			t.Errorf("HOTP(%d) = %s, want %s", i, got, w)
		}
	}
}

// TestTOTPVectors checks the SHA-1 vectors of RFC 6238 Appendix B (8 digits).
func TestTOTPVectors(t *testing.T) {
	t.Parallel()

	secret := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		if got := hotp(secret, TOTPStep(time.Unix(v.unix, 0)), 8); got != v.want {
			t.Errorf("TOTP(%d) = %s, want %s", v.unix, got, v.want)
		}
	}
}

func TestMatchTOTP(t *testing.T) {
	t.Parallel()

	secret := NewTOTPSecret()
	now := time.Date(2026, 11, 19, 12, 0, 10, 0, time.UTC)
	for _, d := range []int{-1, 0, 1} {
		step := TOTPStep(now.Add(time.Duration(d) * TOTPPeriod))
		got, ok := MatchTOTP(secret, TOTPCode(secret, step), now)
		if !ok || got != step {
			t.Errorf("code of step %+d: (%d, %v), want (%d, true)", d, got, ok, step)
		}
	}
	for _, d := range []int{-2, 2} {
		step := TOTPStep(now.Add(time.Duration(d) * TOTPPeriod))
		if _, ok := MatchTOTP(secret, TOTPCode(secret, step), now); ok {
			t.Errorf("code of step %+d accepted outside the skew", d)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", " 123456", "１２３４５６"} {
		if _, ok := MatchTOTP(secret, bad, now); ok {
			t.Errorf("malformed code %q accepted", bad)
		}
	}
}

func TestTOTPURI(t *testing.T) {
	t.Parallel()

	secret := bytes.Repeat([]byte{0xa5}, TOTPSecretBytes)
	u, err := url.Parse(TOTPURI("Acme Pentmax", "ada@example.test", secret))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Acme Pentmax:ada@example.test" {
		t.Errorf("URI = %s", u)
	}
	q := u.Query()
	if q.Get("secret") != EncodeTOTPSecret(secret) || q.Get("issuer") != "Acme Pentmax" ||
		q.Get("digits") != "6" || q.Get("period") != "30" || q.Get("algorithm") != "SHA1" {
		t.Errorf("query = %v", q)
	}
	if strings.Contains(EncodeTOTPSecret(secret), "=") {
		t.Error("secret is padded")
	}
}

func TestRecoveryCodes(t *testing.T) {
	t.Parallel()

	uid, _ := id.New()
	other, _ := id.New()
	codes, hashes := NewRecoveryCodes(uid)
	if len(codes) != RecoveryCodeCount || len(hashes) != RecoveryCodeCount {
		t.Fatalf("got %d codes, %d hashes", len(codes), len(hashes))
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if len(c) != 19 || c[4] != '-' || c[9] != '-' || c[14] != '-' {
			t.Errorf("code %q is not formatted XXXX-XXXX-XXXX-XXXX", c)
		}
		if seen[c] {
			t.Errorf("duplicate code %q", c)
		}
		seen[c] = true
		for _, typed := range []string{c, strings.ToLower(c), strings.ReplaceAll(c, "-", " "), strings.ReplaceAll(c, "-", "")} {
			n, ok := NormalizeRecoveryCode(typed)
			if !ok || !bytes.Equal(RecoveryCodeHash(uid, n), hashes[i]) {
				t.Errorf("typed %q does not match its hash", typed)
			}
		}
		n, _ := NormalizeRecoveryCode(c)
		if bytes.Equal(RecoveryCodeHash(other, n), hashes[i]) {
			t.Error("hash does not depend on the user")
		}
	}
	for _, bad := range []string{"", "ABCD-EFGH", "ABCD-EFGH-IJKL-MNO1", "ABCD-EFGH-IJKL-MNOP-Q", strings.Repeat("A", 65)} {
		if _, ok := NormalizeRecoveryCode(bad); ok {
			t.Errorf("malformed code %q accepted", bad)
		}
	}
}

func TestKeyringSealsAndBindsOwner(t *testing.T) {
	t.Parallel()

	k1, k2 := bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 4), bytes.Repeat([]byte{9, 8, 7, 6, 5, 4, 3, 2}, 4)
	old, err := NewKeyring(k1)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyring(k1, k2)
	if err != nil {
		t.Fatal(err)
	}
	if ring.CurrentKeyID() != KeyID(k2) || !ring.Has(KeyID(k1)) || len(KeyID(k1)) != 16 {
		t.Fatalf("key IDs: current %s", ring.CurrentKeyID())
	}
	a, _ := id.New()
	b, _ := id.New()
	sealed, kid := old.seal([]byte("secret"), totpAAD(a))
	if len(sealed) != nonceSize+len("secret")+tagSize {
		t.Errorf("sealed length %d", len(sealed))
	}
	if got, err := ring.open(kid, sealed, totpAAD(a)); err != nil || string(got) != "secret" {
		t.Fatalf("open with the newer ring = %q, %v", got, err)
	}
	if _, err := ring.open(kid, sealed, totpAAD(b)); !errors.Is(err, ErrDecrypt) {
		t.Errorf("value moved to another user: %v", err)
	}
	if _, err := ring.open(kid, sealed, webauthnAAD(a, a)); !errors.Is(err, ErrDecrypt) {
		t.Errorf("TOTP value opened as credential: %v", err)
	}
	if _, err := old.open(KeyID(k2), sealed, totpAAD(a)); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown key: %v", err)
	}
	tampered := append([]byte{}, sealed...)
	tampered[len(tampered)-1] ^= 1
	if _, err := ring.open(kid, tampered, totpAAD(a)); !errors.Is(err, ErrDecrypt) {
		t.Errorf("tampered value: %v", err)
	}
	if _, err := NewKeyring(k1, k1); err == nil {
		t.Error("duplicate key accepted")
	}
	if _, err := NewKeyring(k1[:16]); err == nil {
		t.Error("short key accepted")
	}
}

func TestQR(t *testing.T) {
	t.Parallel()

	q, err := NewQR(TOTPURI("Pentmax", "a-rather-long-address@example.test", NewTOTPSecret()))
	if err != nil {
		t.Fatal(err)
	}
	if q.Size < 21 || len(q.Rows) != q.Size {
		t.Fatalf("size %d, %d rows", q.Size, len(q.Rows))
	}
	for _, r := range q.Rows {
		if len(r) != q.Size || strings.Trim(r, "01") != "" {
			t.Fatalf("row %q", r)
		}
	}
	// Finder pattern in the top-left corner.
	if q.Rows[0][:7] != "1111111" || q.Rows[1][:7] != "1000001" {
		t.Errorf("no finder pattern: %q / %q", q.Rows[0][:7], q.Rows[1][:7])
	}
}

func TestValidCredentialName(t *testing.T) {
	t.Parallel()

	for _, ok := range []string{"YubiKey", "Laptop – Touch ID", strings.Repeat("é", MaxCredentialName)} {
		if !ValidCredentialName(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", " key", "key ", "a\nb", "a" + string(rune(0x202e)) + "b", strings.Repeat("k", MaxCredentialName+1)} {
		if ValidCredentialName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
