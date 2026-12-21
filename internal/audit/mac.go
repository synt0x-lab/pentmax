package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// macDomain separates detail MACs from the chain's event hashes and from
// key fingerprints.
const macDomain = "pentmax-audit-detail-mac-v1\x00"

// DetailMAC proves a value that is kept outside the audit log without
// copying it into the log: an event records the MAC (and the key ID) and the
// value lives where it can be deleted, e.g. the reason of an acknowledged
// warning in the engagement timeline. Anyone with the key can
// later check that a value is the one the event saw; without the key the MAC
// reveals nothing about it, and a low-entropy value cannot be guessed
// offline.
//
// The purpose (e.g. "timeline.reason") is part of the MAC, so a MAC made for
// one kind of value is not valid for another. The MAC is hex encoded.
func (k *Keyring) DetailMAC(purpose string, value []byte) (kid, mac string) {
	return k.current, hex.EncodeToString(detailMAC(k.keys[k.current], purpose, value))
}

// CheckDetailMAC reports whether mac is the MAC of value for purpose under
// the key kid. It is false for keys the keyring does not hold.
func (k *Keyring) CheckDetailMAC(kid, purpose string, value []byte, mac string) bool {
	key, ok := k.keys[kid]
	if !ok {
		return false
	}
	got, err := hex.DecodeString(mac)
	if err != nil {
		return false
	}
	return hmac.Equal(got, detailMAC(key, purpose, value))
}

func detailMAC(key []byte, purpose string, value []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(macDomain))
	h.Write([]byte(purpose))
	h.Write([]byte{0})
	h.Write(value)
	return h.Sum(nil)
}
