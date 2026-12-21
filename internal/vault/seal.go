package vault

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
	// WrappedKeySize is the length of a wrapped data key: nonce, key, tag.
	WrappedKeySize = nonceSize + keySize + tagSize
	// keyIDDomain separates the key fingerprints from any other use.
	keyIDDomain = "pentmax-vault-key-id-v1\x00"
	// Associated-data domains: the secret under its data key, and the data
	// key under a vault key.
	valueDomain = "pentmax-vault-secret-v1\x00"
	wrapDomain  = "pentmax-vault-wrap-v1\x00"
)

var (
	// ErrUnknownKey means the vault key that wrapped a data key is not
	// configured.
	ErrUnknownKey = errors.New("vault: the key that wrapped this secret is not configured")
	// ErrDecrypt means a sealed value failed authentication: wrong key,
	// corruption, or a value moved to another entry or engagement.
	ErrDecrypt = errors.New("vault: decryption failed")
)

// Keyring holds the vault.keys keys. The last configured key wraps the data
// keys of new secrets; all keys unwrap.
type Keyring struct {
	keys    map[string]cipher.AEAD
	current string
}

// NewKeyring builds a key ring from 32-byte keys, oldest first.
func NewKeyring(keys ...[]byte) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, errors.New("vault: no key")
	}
	k := &Keyring{keys: make(map[string]cipher.AEAD, len(keys))}
	for _, key := range keys {
		if len(key) != keySize {
			return nil, errors.New("vault: keys must be 32 bytes")
		}
		aead, err := newAEAD(key)
		if err != nil {
			return nil, err
		}
		kid := KeyID(key)
		if _, dup := k.keys[kid]; dup {
			return nil, errors.New("vault: duplicate key")
		}
		k.keys[kid] = aead
		k.current = kid
	}
	return k, nil
}

// KeyringFromConfig builds the key ring from vault.keys (config.VaultKeys
// validates it).
func KeyringFromConfig(s config.Secret) (*Keyring, error) {
	keys, err := config.VaultKeys(s)
	if err != nil {
		return nil, err
	}
	return NewKeyring(keys...)
}

// KeyID is the public fingerprint of a key, stored with every data key it
// wrapped: the first 16 hex digits of a domain-separated SHA-256.
func KeyID(key []byte) string {
	sum := sha256.Sum256(append([]byte(keyIDDomain), key...))
	return hex.EncodeToString(sum[:])[:16]
}

// CurrentKeyID identifies the key that wraps new data keys.
func (k *Keyring) CurrentKeyID() string { return k.current }

// Has reports whether the key ring can unwrap data keys wrapped by kid.
func (k *Keyring) Has(kid string) bool {
	_, ok := k.keys[kid]
	return ok
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealed is the stored form of a secret.
type sealed struct {
	Secret     []byte // nonce ‖ ciphertext ‖ tag under the data key
	WrappedKey []byte // nonce ‖ data key ‖ tag under the vault key KeyID
	KeyID      string
}

// aad binds a value to its entry and engagement.
func aad(domain string, entryID, engagementID id.ID) []byte {
	b := make([]byte, 0, len(domain)+2*len(entryID))
	b = append(b, domain...)
	b = append(b, entryID[:]...)
	return append(b, engagementID[:]...)
}

func seal(aead cipher.AEAD, plaintext, ad []byte) []byte {
	nonce := make([]byte, nonceSize, nonceSize+len(plaintext)+tagSize)
	_, _ = rand.Read(nonce) // crypto/rand.Read never returns an error (Go ≥ 1.24)
	return aead.Seal(nonce, nonce, plaintext, ad)
}

func open(aead cipher.AEAD, value, ad []byte) ([]byte, error) {
	if len(value) < nonceSize+tagSize {
		return nil, ErrDecrypt
	}
	plain, err := aead.Open(nil, value[:nonceSize], value[nonceSize:], ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// seal encrypts a secret under a fresh data key and wraps that key with the
// current vault key. The data key is erased before returning.
func (k *Keyring) seal(entryID, engagementID id.ID, plaintext []byte) (sealed, error) {
	dek := make([]byte, keySize)
	_, _ = rand.Read(dek)
	defer clear(dek)
	aead, err := newAEAD(dek)
	if err != nil {
		return sealed{}, err
	}
	return sealed{
		Secret:     seal(aead, plaintext, aad(valueDomain, entryID, engagementID)),
		WrappedKey: seal(k.keys[k.current], dek, aad(wrapDomain, entryID, engagementID)),
		KeyID:      k.current,
	}, nil
}

// unwrap returns the data key of an entry. The caller erases it.
func (k *Keyring) unwrap(entryID, engagementID id.ID, wrapped []byte, kid string) ([]byte, error) {
	kek, ok := k.keys[kid]
	if !ok {
		return nil, ErrUnknownKey
	}
	dek, err := open(kek, wrapped, aad(wrapDomain, entryID, engagementID))
	if err != nil {
		return nil, err
	}
	if len(dek) != keySize {
		clear(dek)
		return nil, ErrDecrypt
	}
	return dek, nil
}

// open decrypts a sealed secret. It fails closed with ErrUnknownKey or
// ErrDecrypt.
func (k *Keyring) open(entryID, engagementID id.ID, s sealed) ([]byte, error) {
	dek, err := k.unwrap(entryID, engagementID, s.WrappedKey, s.KeyID)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	aead, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}
	return open(aead, s.Secret, aad(valueDomain, entryID, engagementID))
}

// rewrap moves a data key to the current vault key. The secret itself is
// not touched.
func (k *Keyring) rewrap(entryID, engagementID id.ID, wrapped []byte, kid string) ([]byte, error) {
	dek, err := k.unwrap(entryID, engagementID, wrapped, kid)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return seal(k.keys[k.current], dek, aad(wrapDomain, entryID, engagementID)), nil
}
