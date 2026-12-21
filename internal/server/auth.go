package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/clientip"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/ratelimit"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// SessionAuthenticator resolves a session token to a principal
// (session.Manager).
type SessionAuthenticator interface {
	Authenticate(ctx context.Context, token string) (identity.Principal, error)
}

// Authenticator signs users in and out, verifies passwords and second
// factors of signed-in users and manages their factors (auth.Service).
type Authenticator interface {
	SignIn(ctx context.Context, surface identity.Surface, email, password string, meta session.Meta) (auth.SignInResult, error)
	SignOut(ctx context.Context, token string, p *identity.Principal, meta session.Meta) error
	Reauthenticate(ctx context.Context, p identity.Principal, token, password string, proof mfa.Proof, meta session.Meta) error
	ChangeOwnPassword(ctx context.Context, p identity.Principal, token, current, next string, meta session.Meta) (auth.SignInResult, error)

	VerifySecondFactor(ctx context.Context, p identity.Principal, token string, proof mfa.Proof, meta session.Meta) (auth.SignInResult, error)
	MFAStatus(ctx context.Context, p identity.Principal) (mfa.Status, error)
	BeginAssertion(ctx context.Context, p identity.Principal, token string) (json.RawMessage, error)
	BeginTOTP(ctx context.Context, p identity.Principal) (mfa.TOTPSetup, error)
	ConfirmTOTP(ctx context.Context, p identity.Principal, token, code string, meta session.Meta) (auth.EnrolResult, error)
	BeginRegistration(ctx context.Context, p identity.Principal, token string) (json.RawMessage, error)
	FinishRegistration(ctx context.Context, p identity.Principal, token, name string, response []byte, meta session.Meta) (auth.EnrolResult, error)
	RemoveTOTP(ctx context.Context, p identity.Principal, meta session.Meta) error
	RemoveCredential(ctx context.Context, p identity.Principal, credID id.ID, meta session.Meta) error
	NewRecoveryCodes(ctx context.Context, p identity.Principal, meta session.Meta) ([]string, error)
}

// LoginRate configures the per-client sign-in limit (config.Auth).
type LoginRate struct {
	Limit  int
	Window time.Duration
}

// noAuth is used when the server runs without identity services (unit
// tests): nobody is signed in and every sign-in fails. Deny by default.
type noAuth struct{}

func (noAuth) Authenticate(context.Context, string) (identity.Principal, error) {
	return identity.Principal{}, session.ErrNoSession
}

func (noAuth) SignIn(context.Context, identity.Surface, string, string, session.Meta) (auth.SignInResult, error) {
	return auth.SignInResult{}, auth.ErrInvalidCredentials
}

func (noAuth) SignOut(context.Context, string, *identity.Principal, session.Meta) error { return nil }

func (noAuth) Reauthenticate(context.Context, identity.Principal, string, string, mfa.Proof, session.Meta) error {
	return auth.ErrInvalidCredentials
}

func (noAuth) ChangeOwnPassword(context.Context, identity.Principal, string, string, string, session.Meta) (auth.SignInResult, error) {
	return auth.SignInResult{}, auth.ErrInvalidCredentials
}

func (noAuth) VerifySecondFactor(context.Context, identity.Principal, string, mfa.Proof, session.Meta) (auth.SignInResult, error) {
	return auth.SignInResult{}, mfa.ErrInvalidProof
}

func (noAuth) MFAStatus(context.Context, identity.Principal) (mfa.Status, error) {
	return mfa.Status{}, nil
}

func (noAuth) BeginAssertion(context.Context, identity.Principal, string) (json.RawMessage, error) {
	return nil, mfa.ErrNoCredentials
}

func (noAuth) BeginTOTP(context.Context, identity.Principal) (mfa.TOTPSetup, error) {
	return mfa.TOTPSetup{}, auth.ErrWrongStep
}

func (noAuth) ConfirmTOTP(context.Context, identity.Principal, string, string, session.Meta) (auth.EnrolResult, error) {
	return auth.EnrolResult{}, mfa.ErrNoEnrolment
}

func (noAuth) BeginRegistration(context.Context, identity.Principal, string) (json.RawMessage, error) {
	return nil, auth.ErrWrongStep
}

func (noAuth) FinishRegistration(context.Context, identity.Principal, string, string, []byte, session.Meta) (auth.EnrolResult, error) {
	return auth.EnrolResult{}, mfa.ErrNoCeremony
}

func (noAuth) RemoveTOTP(context.Context, identity.Principal, session.Meta) error {
	return mfa.ErrNotFound
}

func (noAuth) RemoveCredential(context.Context, identity.Principal, id.ID, session.Meta) error {
	return mfa.ErrNotFound
}

func (noAuth) NewRecoveryCodes(context.Context, identity.Principal, session.Meta) ([]string, error) {
	return nil, auth.ErrWrongStep
}

// withClientIP stores the client address (clientip.Resolver) in the
// request context for throttling, audit and access logs.
func withClientIP(res *clientip.Resolver) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(clientip.WithAddr(r.Context(), res.Resolve(r))))
		})
	}
}

// withCSRFProtection rejects cross-origin state-changing requests:
// http.CrossOriginProtection checks Sec-Fetch-Site, falling
// back to Origin vs. Host. In addition, state-changing API requests with a
// body must be application/json, which a cross-site HTML form cannot send.
// The file upload route takes application/octet-stream instead, which a form
// cannot send either and a cross-origin script could only send after a
// CORS preflight that pentmax never grants; it accepts nothing
// else.
func withCSRFProtection(next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, http.StatusForbidden, "Cross-origin request rejected.")
	}))
	return cop.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isRawUpload(r) {
			if !isOctetStream(r.Header.Get("Content-Type")) {
				writeProblem(w, r, http.StatusUnsupportedMediaType, "The file must be sent as application/octet-stream.")
				return
			}
		} else if isAPI(r) && !isSafeMethod(r.Method) && r.ContentLength != 0 && !isJSON(r.Header.Get("Content-Type")) {
			writeProblem(w, r, http.StatusUnsupportedMediaType, "Request body must be application/json.")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// credentials resolves personal API tokens and limits failed
// attempts per client address.
type credentials struct {
	tokens  TokenAdmin
	limiter *ratelimit.Limiter
	// retryAfter is the time until the limiter grants a new attempt.
	retryAfter time.Duration
}

// withSession resolves the session cookie or the API token of API requests
// to a principal. Requests without either continue anonymously; policies
// decide. A cookie that no longer refers to a valid session is cleared.
//
// An Authorization header is answered here, never passed on anonymously,
// so a script learns at once that its token does not work:
// together with a session cookie 400 (one credential per request); not a
// valid Bearer token 401 with WWW-Authenticate, counted per client address;
// over the limit 429. A valid token becomes a principal in state
// identity.StateToken, and its ID marks the request's audit events.
func withSession(sessions SessionAuthenticator, creds credentials, log *slog.Logger) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isAPI(r) {
				next.ServeHTTP(w, r)
				return
			}
			token := session.TokenFromRequest(r)
			if bearer, present := bearerToken(r); present {
				if token != "" {
					writeProblem(w, r, http.StatusBadRequest, "Send either a session cookie or an API token, not both.")
					return
				}
				if r, ok := creds.authenticate(w, r, bearer, log); ok {
					next.ServeHTTP(w, r)
				}
				return
			}
			if token == "" {
				next.ServeHTTP(w, r)
				return
			}
			p, err := sessions.Authenticate(r.Context(), token)
			switch {
			case err == nil:
				r = r.WithContext(identity.WithPrincipal(r.Context(), p))
			case errors.Is(err, session.ErrNoSession):
				session.ClearCookie(w)
			default:
				log.ErrorContext(r.Context(), "session lookup failed", slog.String("error", err.Error()))
				writeProblem(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// authenticate resolves the Bearer token of r. It writes the error response
// and reports false when the token is not accepted.
func (c credentials) authenticate(w http.ResponseWriter, r *http.Request, bearer string, log *slog.Logger) (*http.Request, bool) {
	key := clientip.RateKey(clientip.FromContext(r.Context()))
	if c.limiter.Blocked(key) {
		log.InfoContext(r.Context(), "API token attempt rate limit exceeded", slog.String("client_ip", requestMeta(r).ClientIP))
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(c.retryAfter.Seconds()))))
		writeProblem(w, r, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return r, false
	}
	p, err := c.tokens.Authenticate(r.Context(), bearer)
	switch {
	case err == nil:
		ctx := audit.WithToken(identity.WithPrincipal(r.Context(), p), p.TokenID)
		return r.WithContext(ctx), true
	case errors.Is(err, apitoken.ErrInvalidToken):
		c.limiter.Allow(key) // counts the failure
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeProblem(w, r, http.StatusUnauthorized, "The API token is not valid: it may be expired or revoked.")
		return r, false
	default:
		log.ErrorContext(r.Context(), "API token lookup failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return r, false
	}
}

func isAPI(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/")
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func isJSON(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "application/json"
}

// sessionAPI implements the session endpoints shared by both surfaces.
type sessionAPI struct {
	surface identity.Surface
	auth    Authenticator
	limiter *ratelimit.Limiter
	// retryAfter is the time until the limiter grants a new attempt.
	retryAfter time.Duration
	now        func() time.Time
	log        *slog.Logger
}

func newSessionAPI(surface identity.Surface, a Authenticator, limiter *ratelimit.Limiter, rate LoginRate, now func() time.Time, log *slog.Logger) *sessionAPI {
	return &sessionAPI{
		surface: surface, auth: a, limiter: limiter, now: now, log: log,
		retryAfter: rate.Window / time.Duration(rate.Limit),
	}
}

// allowAttempt applies the per-client limit to every request that
// verifies a password or a second factor (sign-in, second factor,
// re-authentication, password change, TOTP confirmation). It
// writes the 429 response and returns false when the limit is exceeded.
func (s *sessionAPI) allowAttempt(w http.ResponseWriter, r *http.Request) bool {
	if s.limiter.Allow(clientip.RateKey(clientip.FromContext(r.Context()))) {
		return true
	}
	s.log.InfoContext(r.Context(), "password attempt rate limit exceeded", slog.String("client_ip", requestMeta(r).ClientIP))
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(s.retryAfter.Seconds()))))
	writeProblem(w, r, http.StatusTooManyRequests, "Too many attempts. Try again later.")
	return false
}

// signIn handles POST /session. render writes the surface-specific body.
func (s *sessionAPI) signIn(w http.ResponseWriter, r *http.Request, email, password string, render func(identity.Principal) any) {
	meta := requestMeta(r)
	if !s.allowAttempt(w, r) {
		return
	}

	res, err := s.auth.SignIn(r.Context(), s.surface, email, password, meta)
	if errors.Is(err, auth.ErrInvalidCredentials) {
		writeProblem(w, r, http.StatusUnauthorized, "Invalid e-mail address or password.")
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "sign-in failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	session.SetCookie(w, res.Token)
	writeJSON(w, http.StatusCreated, render(res.Principal))
}

// signOut handles DELETE /session. It always clears the cookie.
func (s *sessionAPI) signOut(w http.ResponseWriter, r *http.Request) {
	var p *identity.Principal
	// An API token has no session to end; signing out with one records
	// nothing.
	if pr, ok := identity.FromContext(r.Context()); ok && pr.State != identity.StateToken {
		p = &pr
	}
	if err := s.auth.SignOut(r.Context(), session.TokenFromRequest(r), p, requestMeta(r)); err != nil {
		s.log.ErrorContext(r.Context(), "sign-out failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	session.ClearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// reauthenticate handles POST /session/reauthenticate: the password and a
// second factor, not a recovery code.
func (s *sessionAPI) reauthenticate(w http.ResponseWriter, r *http.Request, password string, in proofInput) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	proof, okProof := in.toProof()
	if !validLength(password, 1, 512) || !okProof || proof.Method == mfa.MethodRecoveryCode {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	if !s.allowAttempt(w, r) {
		return
	}
	err := s.auth.Reauthenticate(r.Context(), p, session.TokenFromRequest(r), password, proof, requestMeta(r))
	if err != nil {
		s.writePasswordError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// changePassword handles PUT /session/password. render writes the
// surface-specific session body.
func (s *sessionAPI) changePassword(w http.ResponseWriter, r *http.Request, currentPassword, next string, render func(identity.Principal) any) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	if !s.allowAttempt(w, r) {
		return
	}
	res, err := s.auth.ChangeOwnPassword(r.Context(), p, session.TokenFromRequest(r), currentPassword, next, requestMeta(r))
	if err != nil {
		s.writePasswordError(w, r, err)
		return
	}
	session.SetCookie(w, res.Token)
	writeJSON(w, http.StatusOK, render(res.Principal))
}

// writePasswordError maps the errors of password verification and password
// changes to problem responses.
func (s *sessionAPI) writePasswordError(w http.ResponseWriter, r *http.Request, err error) {
	var pe *auth.PolicyError
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeProblemCode(w, r, http.StatusForbidden, codeInvalidPassword, "The password is not correct.")
	case errors.Is(err, auth.ErrAccountLocked):
		writeProblemCode(w, r, http.StatusTooManyRequests, codeAccountLocked,
			"Too many failed password attempts. Try again later.")
	case errors.Is(err, auth.ErrSamePassword):
		writeProblemCode(w, r, http.StatusBadRequest, codeSamePassword, "The new password must differ from the current one.")
	case errors.As(err, &pe):
		writePolicyProblem(w, r, pe)
	case errors.Is(err, auth.ErrInvalidSecondFactor), errors.Is(err, mfa.ErrInvalidProof),
		errors.Is(err, auth.ErrWrongStep), errors.Is(err, mfa.ErrNoCeremony), errors.Is(err, session.ErrNoSession):
		s.writeMFAError(w, r, err)
	default:
		s.log.ErrorContext(r.Context(), "password operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

// writePolicyProblem reports password policy violations.
func writePolicyProblem(w http.ResponseWriter, r *http.Request, pe *auth.PolicyError) {
	writeProblemDetails(w, r, problem{
		Status: http.StatusBadRequest, Code: codePasswordPolicy,
		Detail: "The password does not meet the password policy.", Violations: pe.Violations,
	})
}

// current returns the principal of a request that passed a surface policy.
func current(r *http.Request) (identity.Principal, bool) {
	return identity.FromContext(r.Context())
}

func requestMeta(r *http.Request) session.Meta {
	ip := ""
	if a := clientip.FromContext(r.Context()); a.IsValid() {
		ip = a.String()
	}
	return session.Meta{ClientIP: ip, UserAgent: r.UserAgent()}
}
