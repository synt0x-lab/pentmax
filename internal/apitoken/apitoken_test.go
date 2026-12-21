package apitoken

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestGeneratedTokens(t *testing.T) {
	t.Parallel()

	s := &Service{}
	seen := map[string]bool{}
	for range 50 {
		token, hash, err := s.generate()
		if err != nil {
			t.Fatal(err)
		}
		if len(token) != Length || Length != 47 || !strings.HasPrefix(token, Prefix) {
			t.Fatalf("token %q: length %d, want %d with prefix %q", token, len(token), Length, Prefix)
		}
		if sum := sha256.Sum256([]byte(token)); string(hash) != string(sum[:]) {
			t.Fatal("hash is not the SHA-256 of the token")
		}
		if seen[token] {
			t.Fatal("duplicate token")
		}
		seen[token] = true
	}
}

func TestHashRejectsNonTokens(t *testing.T) {
	t.Parallel()

	s := &Service{rand: func(b []byte) {
		for i := range b {
			b[i] = byte(i)
		}
	}}
	good, _, err := s.generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := Hash(good); !ok {
		t.Fatalf("a generated token is rejected: %q", good)
	}
	for _, bad := range []string{
		"",
		Prefix,
		"PMX_" + good[len(Prefix):], // prefix is case-sensitive
		"pmx-" + good[len(Prefix):], // another prefix
		good[:Length-1],             // too short
		good + "A",                  // too long
		good[:Length-1] + "=",       // padding
		good[:Length-1] + "+",       // standard alphabet
		good[:Length-2] + "\x00A",   // control byte
		strings.Repeat("A", Length), // no prefix
		Prefix + strings.Repeat("_", Length-len(Prefix)-1) + "B", // non-canonical last character
	} {
		if _, ok := Hash(bad); ok {
			t.Errorf("Hash(%q) accepted", bad)
		}
	}
}

func TestValidName(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"CI", "Burp export – laptop", strings.Repeat("é", MaxName)} {
		if !ValidName(name) {
			t.Errorf("ValidName(%q) = false", name)
		}
	}
	for _, name := range []string{"", " CI", "CI ", "a\nb", "a\u202eb", strings.Repeat("a", MaxName+1), "\xff"} {
		if ValidName(name) {
			t.Errorf("ValidName(%q) = true", name)
		}
	}
}

func TestConfigDays(t *testing.T) {
	t.Parallel()

	c := Config{DefaultLifetime: 30 * 24 * 3600e9, MaxLifetime: 90 * 24 * 3600e9}
	if c.DefaultDays() != 30 || c.MaxDays() != 90 {
		t.Errorf("days = %d, %d", c.DefaultDays(), c.MaxDays())
	}
}
