package auth

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Password length limits in characters (Unicode code points) after NFKC
// normalization (NIST SP 800-63B §3.1.1.2).
const (
	MinPasswordLength = 12
	MaxPasswordLength = 128
	// maxPasswordBytes bounds the input before normalization, so that
	// oversized requests are rejected before any expensive work.
	maxPasswordBytes = 4 * MaxPasswordLength
	// minDistinctChars rejects repetitive passwords such as "abababababab".
	minDistinctChars = 5
	// minContextLen is the shortest e-mail part checked as a context word.
	minContextLen = 4
)

// Policy violation codes. They are stable and returned to API clients, which
// translate them; they never contain the password.
const (
	ViolationTooShort         = "too_short"
	ViolationTooLong          = "too_long"
	ViolationInvalidCharacter = "invalid_character"
	ViolationCommon           = "common"
	ViolationContext          = "contains_context"
	ViolationRepetitive       = "repetitive"
)

// PolicyError lists the rules a password violates.
type PolicyError struct {
	Violations []string
}

func (e *PolicyError) Error() string {
	return "password does not meet the policy: " + strings.Join(e.Violations, ", ")
}

// contextWords are product-specific words a password must not contain.
var contextWords = []string{"pentmax"}

// CheckPassword checks password against the policy: length, no control
// characters, not a common or breached password, not built from the
// user's e-mail address or the product name, not repetitive. There are no
// composition rules and no expiry (NIST SP 800-63B).
func CheckPassword(password, email string) error {
	if len(password) > maxPasswordBytes {
		return &PolicyError{Violations: []string{ViolationTooLong}}
	}
	if !utf8.ValidString(password) {
		return &PolicyError{Violations: []string{ViolationInvalidCharacter}}
	}

	normalized := normalizePassword(password)
	var v []string
	n := utf8.RuneCountInString(normalized)
	switch {
	case n < MinPasswordLength:
		v = append(v, ViolationTooShort)
	case n > MaxPasswordLength:
		v = append(v, ViolationTooLong)
	}
	if strings.IndexFunc(normalized, unicode.IsControl) >= 0 {
		v = append(v, ViolationInvalidCharacter)
	}

	lower := strings.ToLower(normalized)
	if isCommonPassword(lower) {
		v = append(v, ViolationCommon)
	}
	if containsContext(lower, email) {
		v = append(v, ViolationContext)
	}
	if distinctRunes(lower) < minDistinctChars {
		v = append(v, ViolationRepetitive)
	}

	if len(v) > 0 {
		return &PolicyError{Violations: v}
	}
	return nil
}

// containsContext reports whether the (lower-case) password contains the
// product name, the local part of the e-mail address or a domain label.
func containsContext(lower, email string) bool {
	words := slices.Clone(contextWords)
	local, domain, _ := strings.Cut(strings.ToLower(email), "@")
	words = append(words, local)
	words = append(words, strings.FieldsFunc(local, isSeparator)...)
	for label := range strings.SplitSeq(domain, ".") {
		words = append(words, label)
	}
	for _, w := range words {
		if utf8.RuneCountInString(w) >= minContextLen && strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

func isSeparator(r rune) bool {
	return r == '.' || r == '_' || r == '-' || r == '+'
}

func distinctRunes(s string) int {
	seen := make(map[rune]struct{})
	for _, r := range s {
		seen[r] = struct{}{}
	}
	return len(seen)
}

// commonPasswordsGz is the bundled list (PASSWORD_LIST.md): sorted,
// lower-case, NFKC-normalized, one entry per line.
//
//go:embed passwords.txt.gz
var commonPasswordsGz []byte

var commonPasswords = sync.OnceValues(loadCommonPasswords)

// loadCommonPasswords decompresses the list once. It is kept as one sorted
// slice of strings (about 1.5 MB) and searched with binary search.
func loadCommonPasswords() ([]string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(commonPasswordsGz))
	if err != nil {
		return nil, fmt.Errorf("common password list: %w", err)
	}
	defer func() { _ = zr.Close() }()

	list := make([]string, 0, 80_000)
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		list = append(list, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("common password list: %w", err)
	}
	if !slices.IsSorted(list) {
		return nil, errors.New("common password list is not sorted")
	}
	return list, nil
}

// isCommonPassword reports whether lower is on the bundled list. If the
// list cannot be loaded (a build defect caught by tests), every password is
// treated as common: the policy fails closed.
func isCommonPassword(lower string) bool {
	list, err := commonPasswords()
	if err != nil {
		return true
	}
	_, found := slices.BinarySearch(list, lower)
	return found
}
