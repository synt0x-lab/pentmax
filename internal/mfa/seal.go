// Package mfa implements the second factors: TOTP (RFC 6238),
// WebAuthn security keys and passkeys (second factor only), and single-use
// recovery codes.
//
// TOTP secrets and WebAuthn credential records are sealed with AES-256-GCM
// under the mfa.keys key ring. The associated data binds every sealed value
// to its owner (and, for WebAuthn, its row), so a value copied to another
// account or row fails to open. Recovery codes are stored only as a
// domain-separated SHA-256: they carry 80 random bits, which no offline
// search can cover.
//
// The package verifies and stores factors; sessions, throttling and audit
// belong to the callers (auth, useradmin).
package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
)

const (
	keySize   = 32
	nonceSize = 12
	tagSize   = 16
	// keyIDDomain separates the key fingerprints from any other use.
	keyIDDomain = "pentmax-mfa-key-id-v1\x00"
	// Associated-data domains of the sealed values.
	totpDomain     = "pentmax-mfa-totp-v1\x00"
	webauthnDomain = "pentmax-mfa-webauthn-v1\x00"
)

var (
	// ErrUnknownKey means the key that sealed a value is not configured.
	ErrUnknownKey = errors.New("mfa: the key that sealed this value is not configured")
	// ErrDecrypt means a sealed value failed authentication: wrong key,
	// corruption, or a value moved to another account or row.
	ErrDecrypt = errors.New("mfa: decryption failed")
)

// Keyring holds the mfa.keys keys. The last configured key seals new
// values; all keys open.
type Keyring struct {
	keys    map[string]cipher.AEAD
	current string
}

// NewKeyring builds a key ring from 32-byte keys, oldest first.
func NewKeyring(keys ...[]byte) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, errors.New("mfa: no key")
	}
	k := &Keyring{keys: make(map[string]cipher.AEAD, len(keys))}
	for _, key := range keys {
		if len(key) != keySize {
			return nil, errors.New("mfa: keys must be 32 bytes")
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		kid := KeyID(key)
		if _, dup := k.keys[kid]; dup {
			return nil, errors.New("mfa: duplicate key")
		}
		k.keys[kid] = aead
		k.current = kid
	}
	return k, nil
}

// KeyringFromConfig builds the key ring from mfa.keys (config.MFAKeys
// validates it).
func KeyringFromConfig(s config.Secret) (*Keyring, error) {
	keys, err := config.MFAKeys(s)
	if err != nil {
		return nil, err
	}
	return NewKeyring(keys...)
}

// KeyID is the public fingerprint of a key stored with every value it
// sealed: the first 16 hex digits of a domain-separated SHA-256.
func KeyID(key []byte) string {
	sum := sha256.Sum256(append([]byte(keyIDDomain), key...))
	return hex.EncodeToString(sum[:])[:16]
}

// CurrentKeyID identifies the key that seals new values.
func (k *Keyring) CurrentKeyID() string { return k.current }

// Has reports whether the key ring can open values sealed by kid.
func (k *Keyring) Has(kid string) bool {
	_, ok := k.keys[kid]
	return ok
}

// seal encrypts plaintext with the current key: nonce ‖ ciphertext ‖ tag.
func (k *Keyring) seal(plaintext, aad []byte) ([]byte, string) {
	nonce := make([]byte, nonceSize, nonceSize+len(plaintext)+tagSize)
	_, _ = rand.Read(nonce) // crypto/rand.Read never returns an error (Go ≥ 1.24)
	return k.keys[k.current].Seal(nonce, nonce, plaintext, aad), k.current
}

// open decrypts a value sealed by kid. It fails closed with ErrUnknownKey
// or ErrDecrypt.
func (k *Keyring) open(kid string, sealed, aad []byte) ([]byte, error) {
	aead, ok := k.keys[kid]
	if !ok {
		return nil, ErrUnknownKey
	}
	if len(sealed) < nonceSize+tagSize {
		return nil, ErrDecrypt
	}
	plain, err := aead.Open(nil, sealed[:nonceSize], sealed[nonceSize:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// totpAAD binds a TOTP secret to its user.
func totpAAD(userID id.ID) []byte {
	return append([]byte(totpDomain), userID[:]...)
}

// webauthnAAD binds a credential record to its row and user.
func webauthnAAD(rowID, userID id.ID) []byte {
	b := append([]byte(webauthnDomain), rowID[:]...)
	return append(b, userID[:]...)
}
