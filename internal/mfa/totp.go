package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: HMAC-SHA-1 is the RFC 6238 default every authenticator app supports; HMAC does not rely on SHA-1's collision resistance.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"
)

// TOTP parameters (RFC 6238 defaults, the only ones every authenticator app
// supports).
const (
	// TOTPSecretBytes is the secret length: 160 bits, the HMAC-SHA-1 block
	// recommendation of RFC 4226.
	TOTPSecretBytes = 20
	// TOTPDigits is the code length.
	TOTPDigits = 6
	// TOTPPeriod is the time step.
	TOTPPeriod = 30 * time.Second
	// TOTPSkew is the number of steps accepted before and after the current
	// one, for clock drift and typing time.
	TOTPSkew = 1
)

// totpEncoding is the base32 alphabet of otpauth URIs, without padding.
var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random secret.
func NewTOTPSecret() []byte {
	b := make([]byte, TOTPSecretBytes)
	_, _ = rand.Read(b)
	return b
}

// EncodeTOTPSecret returns the secret as users type it into an app.
func EncodeTOTPSecret(secret []byte) string {
	return totpEncoding.EncodeToString(secret)
}

// TOTPStep returns the time step of t.
func TOTPStep(t time.Time) uint64 {
	return uint64(t.Unix()) / uint64(TOTPPeriod/time.Second) //nolint:gosec // G115: Unix time after 1970.
}

// TOTPCode returns the code of secret for step (RFC 4226 HOTP with the
// step as counter, dynamic truncation, TOTPDigits digits).
func TOTPCode(secret []byte, step uint64) string {
	return hotp(secret, step, TOTPDigits)
}

func hotp(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// MatchTOTP returns the step within TOTPSkew of now whose code is code,
// comparing every candidate in constant time. Whether the step was already
// used is the caller's check (AdvanceTOTPStep).
func MatchTOTP(secret []byte, code string, now time.Time) (uint64, bool) {
	if !validTOTPCode(code) {
		return 0, false
	}
	cur := TOTPStep(now)
	var (
		found uint64
		ok    int
	)
	for d := -TOTPSkew; d <= TOTPSkew; d++ {
		step := cur + uint64(d) // d is small and cur far from 0: no wrap-around.
		eq := subtle.ConstantTimeCompare([]byte(TOTPCode(secret, step)), []byte(code))
		if eq == 1 && ok == 0 {
			found = step
		}
		ok |= eq
	}
	return found, ok == 1
}

func validTOTPCode(code string) bool {
	if len(code) != TOTPDigits {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// TOTPURI returns the otpauth URI (Key Uri Format) that authenticator apps
// import from the QR code: issuer and account in the label and the issuer
// parameter, the RFC 6238 defaults spelt out.
func TOTPURI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", EncodeTOTPSecret(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(TOTPDigits))
	q.Set("period", fmt.Sprint(int(TOTPPeriod/time.Second)))
	return "otpauth://totp/" + label + "?" + q.Encode()
}
