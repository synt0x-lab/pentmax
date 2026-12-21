package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

// codeTooManyTokens: the user has tokens.max_per_user unexpired tokens.
const codeTooManyTokens = "too_many_tokens"

// TokenAdmin manages personal API tokens and resolves them in requests
// (apitoken.Service).
type TokenAdmin interface {
	Authenticate(ctx context.Context, token string) (identity.Principal, error)
	Create(ctx context.Context, a audit.Actor, p identity.Principal, in apitoken.Input) (apitoken.Created, error)
	List(ctx context.Context, owner id.ID) ([]apitoken.Token, error)
	Revoke(ctx context.Context, a audit.Actor, owner, tokenID id.ID) error
	Config() apitoken.Config
}

// noTokens is used without a token service: no token is valid, none can be
// created.
type noTokens struct{}

func (noTokens) Authenticate(context.Context, string) (identity.Principal, error) {
	return identity.Principal{}, apitoken.ErrInvalidToken
}

func (noTokens) Create(context.Context, audit.Actor, identity.Principal, apitoken.Input) (apitoken.Created, error) {
	return apitoken.Created{}, apitoken.ErrNotAllowed
}

func (noTokens) List(context.Context, id.ID) ([]apitoken.Token, error) { return nil, nil }

func (noTokens) Revoke(context.Context, audit.Actor, id.ID, id.ID) error { return apitoken.ErrNotFound }

func (noTokens) Config() apitoken.Config {
	return apitoken.Config{DefaultLifetime: 30 * 24 * time.Hour, MaxLifetime: 90 * 24 * time.Hour, MaxPerUser: 20}
}

// tokensAPI implements the token routes: the own tokens of a full session,
// and the tokens of any user for admins.
type tokensAPI struct {
	tokens TokenAdmin
	now    func() time.Time
	log    *slog.Logger
}

// listOwn handles GET /session/tokens.
func (a *tokensAPI) listOwn(w http.ResponseWriter, r *http.Request) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	a.list(w, r, p.UserID)
}

// listOf handles GET /users/{id}/tokens (admin).
func (a *tokensAPI) listOf(w http.ResponseWriter, r *http.Request, uid id.ID) {
	a.list(w, r, uid)
}

func (a *tokensAPI) list(w http.ResponseWriter, r *http.Request, owner id.ID) {
	tokens, err := a.tokens.List(r.Context(), owner)
	if err != nil {
		a.fail(w, r, "listing API tokens", err)
		return
	}
	cfg := a.tokens.Config()
	out := internalapi.ApiTokenList{
		Items:               make([]internalapi.ApiToken, 0, len(tokens)),
		DefaultLifetimeDays: cfg.DefaultDays(), MaxLifetimeDays: cfg.MaxDays(), MaxPerUser: cfg.MaxPerUser,
	}
	for _, t := range tokens {
		out.Items = append(out.Items, toAPIToken(t))
	}
	writeJSON(w, http.StatusOK, out)
}

// create handles POST /session/tokens: a full session after a recent
// re-authentication, so a stolen session cookie alone does not
// mint a long-lived credential.
func (a *tokensAPI) create(w http.ResponseWriter, r *http.Request) {
	if !requireRecentAuth(w, r, a.now) {
		return
	}
	var req internalapi.ApiTokenCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	p, _ := current(r)
	in := apitoken.Input{Name: req.Name, Scope: identity.TokenScope(req.Scope)}
	if req.ExpiresInDays != nil {
		if *req.ExpiresInDays == 0 {
			// 0 means "the default" inside the service; on the wire it is out
			// of range like any other value below 1.
			writeTokenField(w, r, &apitoken.FieldError{Field: "expires_in_days", Reason: apitoken.ReasonRange})
			return
		}
		in.Days = *req.ExpiresInDays
	}
	created, err := a.tokens.Create(r.Context(), actorOf(r), p, in)
	if err != nil {
		a.fail(w, r, "creating an API token", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, internalapi.ApiTokenCreated{Token: toAPIToken(created.Token), Secret: created.Secret})
}

// revokeOwn handles DELETE /session/tokens/{tokenId}.
func (a *tokensAPI) revokeOwn(w http.ResponseWriter, r *http.Request, tid id.ID) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	a.revoke(w, r, p.UserID, tid)
}

// revokeOf handles DELETE /users/{id}/tokens/{tokenId} (admin).
func (a *tokensAPI) revokeOf(w http.ResponseWriter, r *http.Request, uid, tid id.ID) {
	a.revoke(w, r, uid, tid)
}

func (a *tokensAPI) revoke(w http.ResponseWriter, r *http.Request, owner, tid id.ID) {
	if err := a.tokens.Revoke(r.Context(), actorOf(r), owner, tid); err != nil {
		a.fail(w, r, "revoking an API token", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *tokensAPI) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	var fe *apitoken.FieldError
	switch {
	case errors.As(err, &fe):
		writeTokenField(w, r, fe)
	case errors.Is(err, apitoken.ErrNotFound), errors.Is(err, apitoken.ErrNotAllowed):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, apitoken.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyTokens, "You have the maximum number of API tokens. Revoke one first.")
	default:
		a.log.ErrorContext(r.Context(), what+" failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func writeTokenField(w http.ResponseWriter, r *http.Request, fe *apitoken.FieldError) {
	writeProblemDetails(w, r, problem{
		Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
		Detail: "The request body is not valid.",
	})
}

func toAPIToken(t apitoken.Token) internalapi.ApiToken {
	return internalapi.ApiToken{
		Id: t.ID, Name: t.Name, Scope: internalapi.ApiTokenScope(t.Scope),
		CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt,
	}
}

// bearerToken returns the credentials of an Authorization header with the
// Bearer scheme (case-insensitive, RFC 9110), and whether the header is
// present at all. A header of another scheme is present but yields "".
func bearerToken(r *http.Request) (token string, present bool) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", false
	}
	if len(values) > 1 {
		return "", true
	}
	scheme, cred, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", true
	}
	return strings.TrimSpace(cred), true
}
