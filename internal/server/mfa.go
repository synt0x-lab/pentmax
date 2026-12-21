package server

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// The second-factor endpoints of both surfaces. The
// policies admit the session states (policy.InternalMFAVerification,
// policy.InternalMFAEnrolment and their portal twins); the handlers add the
// recent re-authentication that changing the factors of a full session
// needs, and auth.Service checks the pending step again.

const (
	codeInvalidSecondFactor = "invalid_second_factor"
	codeWrongStep           = "wrong_step"
	codeLastFactor          = "last_factor"
	codeNoSecurityKey       = "no_security_key"
	codeTooManySecurityKeys = "too_many_security_keys"
	codeNoPendingSetup      = "no_pending_setup"
)

// maxMFACode bounds the code of a proof (MFAProof.code).
const maxMFACode = 64

// mfaRender writes the surface-specific bodies of the MFA endpoints.
type mfaRender struct {
	session   func(identity.Principal) any
	status    func(mfa.Status) any
	setup     func(mfa.TOTPSetup) any
	options   func(json.RawMessage) any
	enrolment func(res auth.EnrolResult, session any) any
	codes     func([]string) any
}

// proofInput is a decoded MFAProof of either surface.
type proofInput struct {
	method     string
	code       *string
	credential *json.RawMessage
}

// toProof validates the shape of a proof: a code for TOTP and recovery
// codes, a credential for WebAuthn, nothing else.
func (in proofInput) toProof() (mfa.Proof, bool) {
	p := mfa.Proof{Method: mfa.Method(in.method)}
	switch p.Method {
	case mfa.MethodTOTP, mfa.MethodRecoveryCode:
		if in.code == nil || in.credential != nil || !validLength(*in.code, 1, maxMFACode) {
			return mfa.Proof{}, false
		}
		p.Code = *in.code
	case mfa.MethodWebAuthn:
		if in.credential == nil || in.code != nil || len(*in.credential) == 0 || len(*in.credential) > mfa.MaxCeremonyResponse {
			return mfa.Proof{}, false
		}
		p.Credential = *in.credential
	default:
		return mfa.Proof{}, false
	}
	return p, true
}

// requireFactorChange lets a factor change through: a partial session at
// the set-up of a first factor, or a full session with a recent
// re-authentication.
func (s *sessionAPI) requireFactorChange(w http.ResponseWriter, r *http.Request) (identity.Principal, bool) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return identity.Principal{}, false
	}
	if p.State == identity.StateFull && !requireRecentAuth(w, r, s.now) {
		return identity.Principal{}, false
	}
	return p, true
}

// mfaStatus handles GET /session/mfa.
func (s *sessionAPI) mfaStatus(w http.ResponseWriter, r *http.Request, rd mfaRender) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	st, err := s.auth.MFAStatus(r.Context(), p)
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rd.status(st))
}

// verify handles POST /session/mfa/verify.
func (s *sessionAPI) verify(w http.ResponseWriter, r *http.Request, in proofInput, rd mfaRender) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	proof, ok := in.toProof()
	if !ok {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	if !s.allowAttempt(w, r) {
		return
	}
	token := session.TokenFromRequest(r)
	res, err := s.auth.VerifySecondFactor(r.Context(), p, token, proof, requestMeta(r))
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	if res.Token != token {
		session.SetCookie(w, res.Token)
	}
	writeJSON(w, http.StatusOK, rd.session(res.Principal))
}

// assertionOptions handles POST /session/mfa/webauthn/assertion-options.
func (s *sessionAPI) assertionOptions(w http.ResponseWriter, r *http.Request, rd mfaRender) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	opts, err := s.auth.BeginAssertion(r.Context(), p, session.TokenFromRequest(r))
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rd.options(opts))
}

// beginTOTP handles POST /session/mfa/totp/setup.
func (s *sessionAPI) beginTOTP(w http.ResponseWriter, r *http.Request, rd mfaRender) {
	p, ok := s.requireFactorChange(w, r)
	if !ok {
		return
	}
	setup, err := s.auth.BeginTOTP(r.Context(), p)
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, rd.setup(setup))
}

// confirmTOTP handles PUT /session/mfa/totp.
func (s *sessionAPI) confirmTOTP(w http.ResponseWriter, r *http.Request, code string, rd mfaRender) {
	if !validLength(code, 1, 16) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	p, ok := s.requireFactorChange(w, r)
	if !ok {
		return
	}
	if !s.allowAttempt(w, r) {
		return
	}
	res, err := s.auth.ConfirmTOTP(r.Context(), p, session.TokenFromRequest(r), code, requestMeta(r))
	s.writeEnrolment(w, r, http.StatusOK, res, err, rd)
}

// registrationOptions handles POST /session/mfa/webauthn/registration-options.
func (s *sessionAPI) registrationOptions(w http.ResponseWriter, r *http.Request, rd mfaRender) {
	p, ok := s.requireFactorChange(w, r)
	if !ok {
		return
	}
	opts, err := s.auth.BeginRegistration(r.Context(), p, session.TokenFromRequest(r))
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rd.options(opts))
}

// registerKey handles POST /session/mfa/webauthn/credentials.
func (s *sessionAPI) registerKey(w http.ResponseWriter, r *http.Request, name string, credential json.RawMessage, rd mfaRender) {
	if !mfa.ValidCredentialName(name) || len(credential) == 0 || len(credential) > mfa.MaxCeremonyResponse {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	p, ok := s.requireFactorChange(w, r)
	if !ok {
		return
	}
	res, err := s.auth.FinishRegistration(r.Context(), p, session.TokenFromRequest(r), name, credential, requestMeta(r))
	s.writeEnrolment(w, r, http.StatusCreated, res, err, rd)
}

func (s *sessionAPI) writeEnrolment(w http.ResponseWriter, r *http.Request, status int, res auth.EnrolResult, err error, rd mfaRender) {
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	var body any
	if res.Session != nil {
		session.SetCookie(w, res.Session.Token)
		body = rd.session(res.Session.Principal)
	}
	if len(res.RecoveryCodes) > 0 {
		w.Header().Set("Cache-Control", "no-store")
	}
	writeJSON(w, status, rd.enrolment(res, body))
}

// removeTOTP handles DELETE /session/mfa/totp.
func (s *sessionAPI) removeTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireFullFactorChange(w, r)
	if !ok {
		return
	}
	s.writeNoContent(w, r, s.auth.RemoveTOTP(r.Context(), p, requestMeta(r)))
}

// removeKey handles DELETE /session/mfa/webauthn/credentials/{credentialId}.
func (s *sessionAPI) removeKey(w http.ResponseWriter, r *http.Request, credID id.ID) {
	p, ok := s.requireFullFactorChange(w, r)
	if !ok {
		return
	}
	s.writeNoContent(w, r, s.auth.RemoveCredential(r.Context(), p, credID, requestMeta(r)))
}

// recoveryCodes handles POST /session/mfa/recovery-codes.
func (s *sessionAPI) recoveryCodes(w http.ResponseWriter, r *http.Request, rd mfaRender) {
	p, ok := s.requireFullFactorChange(w, r)
	if !ok {
		return
	}
	codes, err := s.auth.NewRecoveryCodes(r.Context(), p, requestMeta(r))
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, rd.codes(codes))
}

// requireFullFactorChange: removing factors and new recovery codes are for
// full sessions with a recent re-authentication.
func (s *sessionAPI) requireFullFactorChange(w http.ResponseWriter, r *http.Request) (identity.Principal, bool) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return identity.Principal{}, false
	}
	if p.State != identity.StateFull {
		writeProblemCode(w, r, http.StatusConflict, codeWrongStep, "Complete the sign-in first.")
		return identity.Principal{}, false
	}
	if !requireRecentAuth(w, r, s.now) {
		return identity.Principal{}, false
	}
	return p, true
}

func (s *sessionAPI) writeNoContent(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		s.writeMFAError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeMFAError maps the errors of the MFA flows to problem responses. A
// failed proof never says why (the audit log does).
func (s *sessionAPI) writeMFAError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, mfa.ErrInvalidProof), errors.Is(err, auth.ErrInvalidSecondFactor), errors.Is(err, mfa.ErrRegistration):
		writeProblemCode(w, r, http.StatusForbidden, codeInvalidSecondFactor, "The second factor could not be verified.")
	case errors.Is(err, auth.ErrAccountLocked):
		writeProblemCode(w, r, http.StatusTooManyRequests, codeAccountLocked, "Too many failed attempts. Try again later.")
	case errors.Is(err, auth.ErrWrongStep):
		writeProblemCode(w, r, http.StatusConflict, codeWrongStep, "The session is not waiting for this step.")
	case errors.Is(err, mfa.ErrLastFactor):
		writeProblemCode(w, r, http.StatusConflict, codeLastFactor, "The last second factor cannot be removed.")
	case errors.Is(err, mfa.ErrNoCredentials):
		writeProblemCode(w, r, http.StatusConflict, codeNoSecurityKey, "No security key is registered.")
	case errors.Is(err, mfa.ErrTooManyCredentials):
		writeProblemCode(w, r, http.StatusConflict, codeTooManySecurityKeys, "At most 10 security keys can be registered.")
	case errors.Is(err, mfa.ErrNoEnrolment), errors.Is(err, mfa.ErrNoCeremony):
		writeProblemCode(w, r, http.StatusConflict, codeNoPendingSetup, "Nothing is pending or it expired. Start again.")
	case errors.Is(err, mfa.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, mfa.ErrInvalidName):
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
	case errors.Is(err, session.ErrNoSession):
		session.ClearCookie(w)
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
	default:
		s.log.ErrorContext(r.Context(), "second-factor operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}
