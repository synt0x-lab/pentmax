package mfa

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/id"
)

const (
	// RecoveryCodeCount is the number of codes in a set.
	RecoveryCodeCount = 10
	// recoveryCodeBytes is the entropy of a code: 80 bits, 16 base32
	// characters. A SHA-256 of 80 random bits cannot be searched offline,
	// so a slow password hash is not needed.
	recoveryCodeBytes = 10
	recoveryCodeChars = 16
	recoveryDomain    = "pentmax-mfa-recovery-v1\x00"
)

// NewRecoveryCodes returns a set of codes formatted for display
// (XXXX-XXXX-XXXX-XXXX) and their storage hashes for userID.
func NewRecoveryCodes(userID id.ID) (codes []string, hashes [][]byte) {
	for range RecoveryCodeCount {
		b := make([]byte, recoveryCodeBytes)
		_, _ = rand.Read(b)
		raw := totpEncoding.EncodeToString(b)
		codes = append(codes, raw[0:4]+"-"+raw[4:8]+"-"+raw[8:12]+"-"+raw[12:16])
		hashes = append(hashes, RecoveryCodeHash(userID, raw))
	}
	return codes, hashes
}

// NormalizeRecoveryCode removes separators and spaces and upper-cases a
// typed code. It returns false for anything that cannot be a code.
func NormalizeRecoveryCode(s string) (string, bool) {
	if len(s) > 64 {
		return "", false
	}
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == '-' || r == ' ':
		case (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7'):
			b.WriteRune(r)
		default:
			return "", false
		}
	}
	if b.Len() != recoveryCodeChars {
		return "", false
	}
	return b.String(), true
}

// RecoveryCodeHash is the stored form of a normalized code of userID.
func RecoveryCodeHash(userID id.ID, normalized string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(recoveryDomain))
	_, _ = h.Write(userID[:])
	_, _ = h.Write([]byte(normalized))
	return h.Sum(nil)
}
