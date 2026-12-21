package mail

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrSealedElsewhere means a sealed payload cannot be opened: it was sealed
// by an earlier run of the server, whose key is gone, or it was changed.
var ErrSealedElsewhere = errors.New("mail: the payload was sealed by another server run")

// sealer protects the parts of a job payload that must not rest in the
// database in clear text: a link with a token, and the address it goes to.
// The key is random per process and never stored, so neither
// the database nor a backup can open a payload. The price: links not yet
// sent when the server restarts are lost and must be requested again.
type sealer struct{ aead cipher.AEAD }

func newSealer() (*sealer, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sealer{aead: aead}, nil
}

// sealDomain binds a sealed value to its purpose (the job kind), so that a
// payload of one kind cannot be replayed as another.
func (s *sealer) seal(domain string, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("mail: sealing: %w", err)
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, plain, []byte(domain))), nil
}

func (s *sealer) open(domain, sealed string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	n := s.aead.NonceSize()
	if err != nil || len(raw) < n+s.aead.Overhead() {
		return ErrSealedElsewhere
	}
	plain, err := s.aead.Open(nil, raw[:n], raw[n:], []byte(domain))
	if err != nil {
		return ErrSealedElsewhere
	}
	if err := json.Unmarshal(plain, v); err != nil {
		return fmt.Errorf("mail: opening: %w", err)
	}
	return nil
}
