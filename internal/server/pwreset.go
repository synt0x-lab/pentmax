package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/pwreset"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// PasswordResetter is the self-service password reset (pwreset.Service).
type PasswordResetter interface {
	Available() bool
	Request(ctx context.Context, surface identity.Surface, email string, meta session.Meta) error
	Reset(ctx context.Context, surface identity.Surface, token, password string, meta session.Meta) error
}

// noReset is used without a reset service: never available.
type noReset struct{}

func (noReset) Available() bool { return false }

func (noReset) Request(context.Context, identity.Surface, string, session.Meta) error {
	return pwreset.ErrUnavailable
}

func (noReset) Reset(context.Context, identity.Surface, string, string, session.Meta) error {
	return pwreset.ErrInvalidToken
}

// resetAPI implements the password reset endpoints of one surface. They are
// public; both count towards the per-client attempt limit of sign-ins.
type resetAPI struct {
	surface  identity.Surface
	svc      PasswordResetter
	sessions *sessionAPI
	log      *slog.Logger
}

type resetAvailability struct {
	Available bool `json:"available"`
}

func (a *resetAPI) availability(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, resetAvailability{Available: a.svc.Available()})
}

type resetRequest struct {
	Email string `json:"email"`
}

// request answers 202 for every well-formed address, before anybody has
// looked it up (pwreset.Request): the answer and its timing say nothing
// about accounts.
func (a *resetAPI) request(w http.ResponseWriter, r *http.Request) {
	var req resetRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.Email, 1, 254) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	if !a.sessions.allowAttempt(w, r) {
		return
	}
	switch err := a.svc.Request(r.Context(), a.surface, req.Email, requestMeta(r)); {
	case err == nil:
		w.WriteHeader(http.StatusAccepted)
	case errors.Is(err, pwreset.ErrUnavailable):
		writeProblemCode(w, r, http.StatusNotFound, codePasswordResetUnavailable, "Password reset is not available.")
	case errors.Is(err, pwreset.ErrInvalidEmail):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "email",
			Detail: "A field of the request is not valid.",
		})
	default:
		a.log.ErrorContext(r.Context(), "password reset request failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

type resetConfirm struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

func (a *resetAPI) confirm(w http.ResponseWriter, r *http.Request) {
	var req resetConfirm
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.Token, 1, 64) || !validLength(req.Password, 1, 512) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	if !a.sessions.allowAttempt(w, r) {
		return
	}
	err := a.svc.Reset(r.Context(), a.surface, req.Token, req.Password, requestMeta(r))
	var pe *auth.PolicyError
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, pwreset.ErrInvalidToken):
		writeProblemCode(w, r, http.StatusNotFound, codePasswordResetInvalid,
			"This password reset link cannot be used. Ask for a new one.")
	case errors.As(err, &pe):
		writePolicyProblem(w, r, pe)
	default:
		a.log.ErrorContext(r.Context(), "password reset failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func (a *internalAPI) GetPasswordReset(w http.ResponseWriter, r *http.Request) {
	a.reset.availability(w, r)
}

func (a *internalAPI) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	a.reset.request(w, r)
}

func (a *internalAPI) ConfirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	a.reset.confirm(w, r)
}

func (a *portalAPI) GetPasswordReset(w http.ResponseWriter, r *http.Request) {
	a.reset.availability(w, r)
}

func (a *portalAPI) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	a.reset.request(w, r)
}

func (a *portalAPI) ConfirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	a.reset.confirm(w, r)
}
