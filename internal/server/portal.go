package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/api/portalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/portal"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// PortalAdmin manages portal access and serves the portal's reads
// (portal.Service).
type PortalAdmin interface {
	Invite(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID, send bool) (portal.Invitation, error)
	RevokeInvitation(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID) error
	RevokeAccess(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID) error
	Inspect(ctx context.Context, token string) (portal.InvitationInfo, error)
	Accept(ctx context.Context, token, password, displayName string, meta session.Meta) (auth.SignInResult, error)
	Scope(ctx context.Context, p identity.Principal) (policy.PortalScope, error)
	Engagements(ctx context.Context, sc policy.PortalScope) ([]portal.Engagement, error)
	Engagement(ctx context.Context, sc policy.PortalScope, eid id.ID) (portal.Engagement, error)
}

// noPortal is used without a database (unit tests): no contact, no
// invitation and no portal data exist.
type noPortal struct{}

func (noPortal) Invite(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, bool) (portal.Invitation, error) {
	return portal.Invitation{}, portal.ErrNotFound
}

func (noPortal) RevokeInvitation(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	return portal.ErrNotFound
}

func (noPortal) RevokeAccess(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	return portal.ErrNotFound
}

func (noPortal) Inspect(context.Context, string) (portal.InvitationInfo, error) {
	return portal.InvitationInfo{}, portal.ErrInvalidInvitation
}

func (noPortal) Accept(context.Context, string, string, string, session.Meta) (auth.SignInResult, error) {
	return auth.SignInResult{}, portal.ErrInvalidInvitation
}

func (noPortal) Scope(context.Context, identity.Principal) (policy.PortalScope, error) {
	return policy.PortalScope{}, portal.ErrNoClient
}

func (noPortal) Engagements(context.Context, policy.PortalScope) ([]portal.Engagement, error) {
	return nil, portal.ErrNoClient
}

func (noPortal) Engagement(context.Context, policy.PortalScope, id.ID) (portal.Engagement, error) {
	return portal.Engagement{}, portal.ErrNotFound
}

// portalAccessAPI implements the invitation and revocation endpoints of the
// internal API (policy.Admin; changes need a recent re-authentication).
type portalAccessAPI struct {
	portal PortalAdmin
	// url is portal.url, or "" for links on the internal origin.
	url string
	now func() time.Time
	log *slog.Logger
}

func (a *portalAccessAPI) invite(w http.ResponseWriter, r *http.Request, cid, kid id.ID) {
	if !requireRecentAuth(w, r, a.now) {
		return
	}
	// The body is optional: without one the link is returned.
	var req internalapi.InviteContactRequest
	if r.ContentLength != 0 && !decodeJSON(w, r, &req) {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	send := req.SendEmail != nil && *req.SendEmail
	inv, err := a.portal.Invite(r.Context(), sc, actorOf(r), cid, kid, send)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.PortalInvitation{Emailed: inv.Emailed, ExpiresAt: inv.ExpiresAt}
	if !inv.Emailed {
		token := inv.Token
		out.Token = &token
	}
	if a.url != "" {
		u := a.url
		out.PortalUrl = &u
	}
	// The token is a credential: never cache the response.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out)
}

func (a *portalAccessAPI) revokeInvitation(w http.ResponseWriter, r *http.Request, cid, kid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.portal.RevokeInvitation(r.Context(), sc, actorOf(r), cid, kid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *portalAccessAPI) revokeAccess(w http.ResponseWriter, r *http.Request, cid, kid id.ID) {
	if !requireRecentAuth(w, r, a.now) {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.portal.RevokeAccess(r.Context(), sc, actorOf(r), cid, kid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *portalAccessAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, portal.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, portal.ErrNoEmail):
		writeProblemCode(w, r, http.StatusConflict, codeNoEmail, "The contact needs an e-mail address to sign in with.")
	case errors.Is(err, portal.ErrPortalAccess):
		writeProblemCode(w, r, http.StatusConflict, codePortalAccess, "The contact already has portal access.")
	case errors.Is(err, portal.ErrEmailTaken):
		writeProblemCode(w, r, http.StatusConflict, codeEmailTaken, "An account with the contact's e-mail address exists.")
	case errors.Is(err, portal.ErrNoPortalAccess):
		writeProblemCode(w, r, http.StatusConflict, codeNoPortalAccess, "The contact has no portal access.")
	case errors.Is(err, portal.ErrNoInvitation):
		writeProblemCode(w, r, http.StatusConflict, codeNoInvitation, "The contact has no pending invitation.")
	case errors.Is(err, portal.ErrMailUnavailable):
		writeProblemCode(w, r, http.StatusConflict, codeMailUnavailable, "Outbound mail is not configured; hand the link over instead.")
	default:
		a.log.ErrorContext(r.Context(), "portal access change failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

// portalReadsAPI implements the invitation acceptance and the data routes
// of the portal API.
type portalReadsAPI struct {
	portal   PortalAdmin
	sessions *sessionAPI
	log      *slog.Logger
}

func (a *portalReadsAPI) inspect(w http.ResponseWriter, r *http.Request) {
	var req portalapi.PortalInvitationToken
	if !decodeJSON(w, r, &req) {
		return
	}
	// Tokens are unguessable, but every lookup counts like a password
	// attempt so that the endpoint cannot be used to probe at volume.
	if !a.sessions.allowAttempt(w, r) {
		return
	}
	info, err := a.portal.Inspect(r.Context(), req.Token)
	if err != nil {
		a.writeInvitationError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, portalapi.PortalInvitationInfo{Email: info.Email, DisplayName: info.Name, ExpiresAt: info.ExpiresAt})
}

func (a *portalReadsAPI) accept(w http.ResponseWriter, r *http.Request) {
	var req portalapi.PortalAcceptInvitationRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.Token, 1, 64) || !validLength(req.Password, 1, 512) || !validLength(req.DisplayName, 1, 200) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	if !a.sessions.allowAttempt(w, r) {
		return
	}
	res, err := a.portal.Accept(r.Context(), req.Token, req.Password, req.DisplayName, requestMeta(r))
	if err != nil {
		a.writeInvitationError(w, r, err)
		return
	}
	session.SetCookie(w, res.Token)
	writeJSON(w, http.StatusCreated, portalSession(res.Principal))
}

func (a *portalReadsAPI) writeInvitationError(w http.ResponseWriter, r *http.Request, err error) {
	var pe *auth.PolicyError
	switch {
	case errors.Is(err, portal.ErrInvalidInvitation):
		writeProblemCode(w, r, http.StatusNotFound, codeInvitationInvalid,
			"This invitation link cannot be used. Ask for a new one.")
	case errors.Is(err, portal.ErrEmailTaken):
		writeProblemCode(w, r, http.StatusConflict, codeEmailTaken,
			"An account with this e-mail address exists already. Ask for a new invitation.")
	case errors.As(err, &pe):
		writePolicyProblem(w, r, pe)
	case errors.Is(err, auth.ErrInvalidDisplayName):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "display_name",
			Detail: "A field of the request is not valid.",
		})
	default:
		a.log.ErrorContext(r.Context(), "invitation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

// scope resolves the portal query scope of the caller. A portal user
// without a client has nothing to see: 404, like a missing object.
func (a *portalReadsAPI) scope(w http.ResponseWriter, r *http.Request) (policy.PortalScope, bool) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return policy.PortalScope{}, false
	}
	sc, err := a.portal.Scope(r.Context(), p)
	if err != nil {
		a.writeReadError(w, r, err)
		return policy.PortalScope{}, false
	}
	return sc, true
}

func (a *portalReadsAPI) engagements(w http.ResponseWriter, r *http.Request) {
	sc, ok := a.scope(w, r)
	if !ok {
		return
	}
	list, err := a.portal.Engagements(r.Context(), sc)
	if err != nil {
		a.writeReadError(w, r, err)
		return
	}
	out := portalapi.PortalEngagementList{Engagements: make([]portalapi.PortalEngagement, 0, len(list))}
	for _, e := range list {
		out.Engagements = append(out.Engagements, portalEngagement(e))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *portalReadsAPI) engagement(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := a.scope(w, r)
	if !ok {
		return
	}
	e, err := a.portal.Engagement(r.Context(), sc, eid)
	if err != nil {
		a.writeReadError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, portalEngagement(e))
}

func (a *portalReadsAPI) writeReadError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, portal.ErrNotFound) || errors.Is(err, portal.ErrNoClient) {
		writeProblem(w, r, http.StatusNotFound, "")
		return
	}
	a.log.ErrorContext(r.Context(), "portal read failed", slog.String("error", err.Error()))
	writeProblem(w, r, http.StatusInternalServerError, "")
}

func portalEngagement(e portal.Engagement) portalapi.PortalEngagement {
	return portalapi.PortalEngagement{
		Id: e.ID, Name: e.Name, State: portalapi.PortalEngagementState(e.State), StateChangedAt: e.StateChangedAt,
	}
}
