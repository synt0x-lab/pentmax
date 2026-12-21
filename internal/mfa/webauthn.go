package mfa

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/synt0x-lab/pentmax/internal/id"
)

// Limits of WebAuthn.
const (
	// MaxCredentials bounds the security keys of one user.
	MaxCredentials = 10
	// MaxCredentialName bounds the name a user gives a key (characters).
	MaxCredentialName = 64
	// MaxCeremonyResponse bounds the browser's JSON response to a ceremony.
	MaxCeremonyResponse = 64 << 10
	// ceremonyTimeout is how long a started ceremony stays valid; also the
	// timeout the browser is given.
	ceremonyTimeout = 5 * time.Minute
)

// Ceremonies stored in webauthn_challenges.ceremony.
const (
	ceremonyRegistration = "registration"
	ceremonyAssertion    = "assertion"
)

// newWebAuthn configures the relying party: second factor only (no
// discoverable credentials are requested, nobody signs in with a key
// alone), no attestation (pentmax does not restrict authenticator models),
// user verification preferred, ceremony timeouts enforced by the server.
func newWebAuthn(issuer, rpID string, origins []string) (*webauthn.WebAuthn, error) {
	if rpID == "" || len(origins) == 0 {
		return nil, errors.New("mfa: WebAuthn relying party ID and origins are required")
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTimeout, TimeoutUVD: ceremonyTimeout}
	return webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         issuer,
		RPOrigins:             origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementDiscouraged,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
}

// waUser adapts an account and its credentials to webauthn.User. The user
// handle is the account ID: random apart from its creation time, no
// personal data.
type waUser struct {
	acct  Account
	creds []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte                         { return u.acct.ID[:] }
func (u waUser) WebAuthnName() string                       { return u.acct.Email }
func (u waUser) WebAuthnDisplayName() string                { return u.acct.DisplayName }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// storedCredential is a decrypted webauthn_credentials row.
type storedCredential struct {
	rowID  id.ID
	record webauthn.Credential
}

func (s *Service) sealCredential(rowID, userID id.ID, c *webauthn.Credential) ([]byte, string, error) {
	b, err := c.MarshalMsg(nil)
	if err != nil {
		return nil, "", fmt.Errorf("encoding credential: %w", err)
	}
	sealed, kid := s.keys.seal(b, webauthnAAD(rowID, userID))
	return sealed, kid, nil
}

func (s *Service) openCredential(rowID, userID id.ID, kid string, sealed []byte) (webauthn.Credential, error) {
	b, err := s.keys.open(kid, sealed, webauthnAAD(rowID, userID))
	if err != nil {
		return webauthn.Credential{}, err
	}
	var c webauthn.Credential
	if rest, err := c.UnmarshalMsg(b); err != nil || len(rest) != 0 {
		return webauthn.Credential{}, fmt.Errorf("%w: credential record", ErrDecrypt)
	}
	return c, nil
}

// challenge is the stored state of a ceremony. Session.UserID binds it to
// the account that started it.
type challenge struct {
	Ceremony string               `json:"ceremony"`
	Session  webauthn.SessionData `json:"session"`
}

func encodeChallenge(c challenge) ([]byte, error) {
	return json.Marshal(c)
}

func decodeChallenge(b []byte) (challenge, error) {
	var c challenge
	err := json.Unmarshal(b, &c)
	return c, err
}
