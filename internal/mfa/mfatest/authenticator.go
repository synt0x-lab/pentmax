// Package mfatest provides a software WebAuthn authenticator for tests: it
// answers the options pentmax sends with real ES256 signatures, "none"
// attestation and a chosen origin, so registration and verification can be
// tested without a browser, including wrong origins and RP IDs.
package mfatest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// Authenticator is one software security key with one credential.
type Authenticator struct {
	key   *ecdsa.PrivateKey
	id    []byte
	count uint32
	// RPID is the relying party ID the authenticator signs for; it may be
	// changed to simulate a phishing site.
	RPID string
	// Origin is the origin the simulated browser reports.
	Origin string
	// FreezeCounter keeps the signature counter from increasing (a cloned
	// key).
	FreezeCounter bool
	// userHandle is the user ID from the registration options.
	userHandle []byte
}

// New returns an authenticator for rpID used from origin.
func New(rpID, origin string) *Authenticator {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	cid := make([]byte, 32)
	_, _ = rand.Read(cid)
	return &Authenticator{key: key, id: cid, RPID: rpID, Origin: origin}
}

var b64 = base64.RawURLEncoding

type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

// Register answers registration options (the JSON pentmax returns) with a
// registration response (the JSON the SPA sends back).
func (a *Authenticator) Register(optionsJSON []byte) ([]byte, error) {
	var o options
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		return nil, fmt.Errorf("mfatest: invalid registration options: %w", err)
	}
	if o.PublicKey.Challenge == "" {
		return nil, errors.New("mfatest: registration options without a challenge")
	}
	uh, err := b64.DecodeString(o.PublicKey.User.ID)
	if err != nil {
		return nil, fmt.Errorf("mfatest: user handle: %w", err)
	}
	a.userHandle = uh
	cdj := a.clientData("webauthn.create", o.PublicKey.Challenge)

	a.count++
	auth := a.authData(0x01|0x04|0x40, a.count)
	auth = append(auth, make([]byte, 16)...)                      // AAGUID: none
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(a.id))) //nolint:gosec // G115: the credential ID has a fixed, short length.
	auth = append(auth, a.id...)
	auth = append(auth, a.coseKey()...)

	att := []byte{0xa3}
	att = appendText(att, "fmt")
	att = appendText(att, "none")
	att = appendText(att, "attStmt")
	att = append(att, 0xa0)
	att = appendText(att, "authData")
	att = appendBytes(att, auth)

	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cdj),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"usb"},
		},
	})
}

// Assert answers assertion options with an assertion response.
func (a *Authenticator) Assert(optionsJSON []byte) ([]byte, error) {
	var o options
	if err := json.Unmarshal(optionsJSON, &o); err != nil || o.PublicKey.Challenge == "" {
		return nil, errors.New("mfatest: invalid assertion options")
	}
	cdj := a.clientData("webauthn.get", o.PublicKey.Challenge)
	if !a.FreezeCounter {
		a.count++
	}
	auth := a.authData(0x01|0x04, a.count)
	h := sha256.Sum256(cdj)
	digest := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cdj),
			"authenticatorData": b64.EncodeToString(auth),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(a.userHandle),
		},
	})
}

func (a *Authenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return b
}

func (a *Authenticator) authData(flags byte, count uint32) []byte {
	rp := sha256.Sum256([]byte(a.RPID))
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	return binary.BigEndian.AppendUint32(out, count)
}

// coseKey encodes the public key as a COSE_Key (EC2, P-256, ES256).
func (a *Authenticator) coseKey() []byte {
	pub, err := a.key.PublicKey.Bytes() // 0x04 ‖ X ‖ Y
	if err != nil {
		panic(err)
	}
	x, y := pub[1:33], pub[33:65]
	k := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	k = appendBytes(k, x)
	k = append(k, 0x22)
	return appendBytes(k, y)
}

// appendText appends a CBOR text string (shorter than 24 bytes).
func appendText(b []byte, s string) []byte {
	return append(append(b, 0x60+byte(len(s))), s...) //nolint:gosec // G115: s is shorter than 24 bytes.
}

// appendBytes appends a CBOR byte string.
func appendBytes(b, v []byte) []byte {
	switch n := len(v); {
	case n < 24:
		b = append(b, 0x40+byte(n))
	case n < 256:
		b = append(b, 0x58, byte(n))
	default:
		b = append(b, 0x59)
		b = binary.BigEndian.AppendUint16(b, uint16(n)) //nolint:gosec // G115: test data below 64 KiB.
	}
	return append(b, v...)
}
