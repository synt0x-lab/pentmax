package auth

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCheckPassword(t *testing.T) {
	t.Parallel()

	const email = "anna.kovacs@example-corp.hu"
	tests := []struct {
		name     string
		password string
		want     []string // nil: accepted
	}{
		{"long passphrase", "correct horse battery staple", nil},
		{"exactly minimum length", "Zq7!mVx2#Lp9", nil},
		{"non-ascii passphrase", "árvíztűrő tükörfúrógép", nil},
		{"spaces allowed, no composition rules", "all lowercase words here", nil},
		{"too short", "Zq7!mVx2#Lp", []string{ViolationTooShort}},
		{"too long", strings.Repeat("abcdefgh", 17), []string{ViolationTooLong}},
		{"oversized input", strings.Repeat("x", maxPasswordBytes+1), []string{ViolationTooLong}},
		{"invalid utf-8", "abcdefghijk\xff", []string{ViolationInvalidCharacter}},
		{"control character", "correct horse\nbattery", []string{ViolationInvalidCharacter}},
		{"common password", "qwertyuiopasdfghjkl", []string{ViolationCommon}},
		{"common password, other case", "QWERTYUIOPASDFGHJKL", []string{ViolationCommon}},
		{"product name", "my pentmax account!", []string{ViolationContext}},
		{"email local part", "xx anna.kovacs 2026", []string{ViolationContext}},
		{"email name part", "kovacs-and-friends!", []string{ViolationContext}},
		{"email domain label", "example-corp rocks 1", []string{ViolationContext}},
		{"repetitive", "abababababababab", []string{ViolationRepetitive}},
		{"several violations", "pentmax", []string{ViolationTooShort, ViolationContext}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := CheckPassword(tt.password, email)
			if tt.want == nil {
				if err != nil {
					t.Errorf("CheckPassword = %v, want accepted", err)
				}
				return
			}
			var pe *PolicyError
			if !errors.As(err, &pe) {
				t.Fatalf("CheckPassword = %v, want PolicyError %v", err, tt.want)
			}
			for _, w := range tt.want {
				if !slices.Contains(pe.Violations, w) {
					t.Errorf("violations = %v, want to include %s", pe.Violations, w)
				}
			}
			if strings.Contains(err.Error(), tt.password) && tt.password != "" {
				t.Error("error message contains the password")
			}
		})
	}
}

func TestShortEmailPartsAreNotContextWords(t *testing.T) {
	t.Parallel()

	// "ab" (local part) and "hu" (TLD) are too short to be meaningful.
	if err := CheckPassword("hu ab correct horse", "ab@x.hu"); err != nil {
		t.Errorf("CheckPassword = %v, want accepted", err)
	}
}

// TestCommonPasswordList checks the bundled list against the rules it was
// generated with (scripts/blocklistgen): loadable, sorted, unique, every
// entry normalized and within the length limits.
func TestCommonPasswordList(t *testing.T) {
	t.Parallel()

	list, err := commonPasswords()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) < 50_000 {
		t.Fatalf("list has %d entries, expected about 73,000", len(list))
	}
	for i, s := range list {
		if i > 0 && list[i-1] >= s {
			t.Fatalf("entry %d not strictly sorted: %q >= %q", i, list[i-1], s)
		}
		if n := utf8.RuneCountInString(s); n < MinPasswordLength || n > MaxPasswordLength {
			t.Fatalf("entry %d has length %d", i, n)
		}
		if s != strings.ToLower(normalizePassword(s)) {
			t.Fatalf("entry %d is not normalized", i)
		}
	}
}
