package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
)

// ReauthWindow is how long a re-authentication (password and second
// factor) unlocks sensitive actions.
const ReauthWindow = 5 * time.Minute

// UserAdmin administers users (useradmin.Service).
type UserAdmin interface {
	List(ctx context.Context) ([]useradmin.User, error)
	Get(ctx context.Context, uid id.ID) (useradmin.User, error)
	Create(ctx context.Context, a useradmin.Actor, u useradmin.NewUser) (useradmin.User, error)
	Update(ctx context.Context, a useradmin.Actor, uid id.ID, u useradmin.Update) (useradmin.User, error)
	Deactivate(ctx context.Context, a useradmin.Actor, uid id.ID) (useradmin.User, error)
	Reactivate(ctx context.Context, a useradmin.Actor, uid id.ID) (useradmin.User, error)
	SetPassword(ctx context.Context, a useradmin.Actor, uid id.ID, password string, temporary bool) (useradmin.User, error)
	Unlock(ctx context.Context, a useradmin.Actor, uid id.ID) (useradmin.User, error)
	ResetMFA(ctx context.Context, a useradmin.Actor, uid id.ID) (useradmin.User, error)
	Remove(ctx context.Context, a useradmin.Actor, uid id.ID, confirmEmail string) (useradmin.User, error)
}

// noUsers is used without a database (unit tests): no users exist.
type noUsers struct{}

func (noUsers) List(context.Context) ([]useradmin.User, error) { return nil, nil }
func (noUsers) Get(context.Context, id.ID) (useradmin.User, error) {
	return useradmin.User{}, useradmin.ErrNotFound
}

func (noUsers) Create(context.Context, useradmin.Actor, useradmin.NewUser) (useradmin.User, error) {
	return useradmin.User{}, errors.New("user administration not configured")
}

func (noUsers) Update(context.Context, useradmin.Actor, id.ID, useradmin.Update) (useradmin.User, error) {
	return useradmin.User{}, useradmin.ErrNotFound
}

func (noUsers) Deactivate(context.Context, useradmin.Actor, id.ID) (useradmin.User, error) {
	return useradmin.User{}, useradmin.ErrNotFound
}

func (noUsers) Reactivate(context.Context, useradmin.Actor, id.ID) (useradmin.User, error) {
	return useradmin.User{}, useradmin.ErrNotFound
}

func (noUsers) SetPassword(context.Context, useradmin.Actor, id.ID, string, bool) (useradmin.User, error) {
	return useradmin.User{}, useradmin.ErrNotFound
}

func (noUsers) Unlock(context.Context, useradmin.Actor, id.ID) (useradmin.User, error) {
	return useradmin.User{}, useradmin.ErrNotFound
}

func (noUsers) ResetMFA(context.Context, useradmin.Actor, id.ID) (useradmin.User, error) {
	return useradmin.User{}, useradmin.ErrNotFound
}

func (noUsers) Remove(context.Context, useradmin.Actor, id.ID, string) (useradmin.User, error) {
	return useradmin.User{}, useradmin.ErrNotFound
}

// usersAPI implements the /users endpoints of the internal API. Every route
// is behind policy.Admin; sensitive changes additionally require a recent
// password confirmation (requireRecentAuth).
type usersAPI struct {
	users UserAdmin
	now   func() time.Time
	log   *slog.Logger
}

func (a *usersAPI) list(w http.ResponseWriter, r *http.Request) {
	users, err := a.users.List(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.UserList{Users: make([]internalapi.AdminUser, 0, len(users))}
	for _, u := range users {
		out.Users = append(out.Users, adminUser(u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *usersAPI) get(w http.ResponseWriter, r *http.Request, uid id.ID) {
	u, err := a.users.Get(r.Context(), uid)
	a.respond(w, r, http.StatusOK, u, err)
}

func (a *usersAPI) create(w http.ResponseWriter, r *http.Request) {
	var req internalapi.CreateUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	role, okRole := parseAdminRole(string(req.Role))
	if !okRole || !validLength(req.Email, 3, 254) || !validLength(req.DisplayName, 1, 200) || !validLength(req.Password, 1, 512) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	actor, ok := a.requireRecentAuth(w, r)
	if !ok {
		return
	}
	u, err := a.users.Create(r.Context(), actor, useradmin.NewUser{
		Email: req.Email, DisplayName: req.DisplayName, Role: role, Password: req.Password,
		// The admin knows this password, so the user must replace it.
		Temporary: true,
	})
	a.respond(w, r, http.StatusCreated, u, err)
}

func (a *usersAPI) update(w http.ResponseWriter, r *http.Request, uid id.ID) {
	var req internalapi.UpdateUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	var upd useradmin.Update
	if req.DisplayName != nil {
		if !validLength(*req.DisplayName, 1, 200) {
			writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
			return
		}
		upd.DisplayName = req.DisplayName
	}
	if req.Role != nil {
		role, ok := parseAdminRole(string(*req.Role))
		if !ok {
			writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
			return
		}
		upd.Role = &role
	}
	if upd.DisplayName == nil && upd.Role == nil {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	var actor useradmin.Actor
	if upd.Role != nil {
		// Any request that names a role is treated as a role change.
		var ok bool
		if actor, ok = a.requireRecentAuth(w, r); !ok {
			return
		}
	} else {
		actor = actorOf(r)
	}
	u, err := a.users.Update(r.Context(), actor, uid, upd)
	a.respond(w, r, http.StatusOK, u, err)
}

func (a *usersAPI) deactivate(w http.ResponseWriter, r *http.Request, uid id.ID) {
	actor, ok := a.requireRecentAuth(w, r)
	if !ok {
		return
	}
	u, err := a.users.Deactivate(r.Context(), actor, uid)
	a.respond(w, r, http.StatusOK, u, err)
}

func (a *usersAPI) reactivate(w http.ResponseWriter, r *http.Request, uid id.ID) {
	actor, ok := a.requireRecentAuth(w, r)
	if !ok {
		return
	}
	u, err := a.users.Reactivate(r.Context(), actor, uid)
	a.respond(w, r, http.StatusOK, u, err)
}

func (a *usersAPI) setPassword(w http.ResponseWriter, r *http.Request, uid id.ID) {
	var req internalapi.SetPasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.Password, 1, 512) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	actor, ok := a.requireRecentAuth(w, r)
	if !ok {
		return
	}
	u, err := a.users.SetPassword(r.Context(), actor, uid, req.Password, true)
	a.respond(w, r, http.StatusOK, u, err)
}

func (a *usersAPI) unlock(w http.ResponseWriter, r *http.Request, uid id.ID) {
	u, err := a.users.Unlock(r.Context(), actorOf(r), uid)
	a.respond(w, r, http.StatusOK, u, err)
}

// resetMFA removes the second factors of another user.
func (a *usersAPI) resetMFA(w http.ResponseWriter, r *http.Request, uid id.ID) {
	actor, ok := a.requireRecentAuth(w, r)
	if !ok {
		return
	}
	u, err := a.users.ResetMFA(r.Context(), actor, uid)
	a.respond(w, r, http.StatusOK, u, err)
}

// remove removes an internal account for good.
func (a *usersAPI) remove(w http.ResponseWriter, r *http.Request, uid id.ID) {
	var req internalapi.RemoveUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.ConfirmEmail, 3, 254) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	actor, ok := a.requireRecentAuth(w, r)
	if !ok {
		return
	}
	u, err := a.users.Remove(r.Context(), actor, uid, req.ConfirmEmail)
	a.respond(w, r, http.StatusOK, u, err)
}

// requireRecentAuth returns the acting admin if they confirmed their
// password within ReauthWindow; otherwise it answers 403 with code
// reauthentication_required, which the SPA turns into a password prompt.
func (a *usersAPI) requireRecentAuth(w http.ResponseWriter, r *http.Request) (useradmin.Actor, bool) {
	if !requireRecentAuth(w, r, a.now) {
		return useradmin.Actor{}, false
	}
	return actorOf(r), true
}

// requireRecentAuth answers 403 with code reauthentication_required unless
// the caller confirmed their password within ReauthWindow.
func requireRecentAuth(w http.ResponseWriter, r *http.Request, now func() time.Time) bool {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return false
	}
	if !p.RecentlyAuthenticated(now(), ReauthWindow) {
		writeProblemCode(w, r, http.StatusForbidden, codeReauthRequired, "Confirm your password and second factor to continue.")
		return false
	}
	return true
}

func actorOf(r *http.Request) useradmin.Actor {
	a := useradmin.Actor{Source: audit.SourceHTTP, ClientIP: requestMeta(r).ClientIP}
	if p, ok := current(r); ok {
		a.UserID = p.UserID
	}
	return a
}

func (a *usersAPI) respond(w http.ResponseWriter, r *http.Request, status int, u useradmin.User, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, status, adminUser(u))
}

// writeError maps useradmin and auth errors to problem responses. Messages
// are fixed strings; error texts never reach the client.
func (a *usersAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var pe *auth.PolicyError
	switch {
	case errors.Is(err, useradmin.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, useradmin.ErrSelf):
		writeProblemCode(w, r, http.StatusForbidden, codeSelf, "This change cannot be applied to your own account.")
	case errors.Is(err, useradmin.ErrLastAdmin):
		writeProblemCode(w, r, http.StatusConflict, codeLastAdmin, "The last active admin cannot be deactivated or demoted.")
	case errors.Is(err, useradmin.ErrConflict):
		writeProblemCode(w, r, http.StatusConflict, codeConflict, "The user was changed concurrently. Reload and try again.")
	case errors.Is(err, useradmin.ErrSurfaceChange):
		writeProblemCode(w, r, http.StatusConflict, codeSurfaceChange,
			"A role change cannot move an account between the internal application and the portal.")
	case errors.Is(err, auth.ErrEmailTaken):
		writeProblemCode(w, r, http.StatusConflict, codeEmailTaken, "The e-mail address is already in use.")
	case errors.Is(err, useradmin.ErrRemoved):
		writeProblemCode(w, r, http.StatusConflict, codeAccountRemoved, "The account was removed; it cannot change any more.")
	case errors.Is(err, useradmin.ErrActive):
		writeProblemCode(w, r, http.StatusConflict, codeAccountActive, "Deactivate the account before removing it.")
	case errors.Is(err, useradmin.ErrOwnsEngagements):
		writeProblemCode(w, r, http.StatusConflict, codeOwnsEngagements, "The account owns engagements; choose another owner first.")
	case errors.Is(err, useradmin.ErrPortalAccount):
		writeProblemCode(w, r, http.StatusConflict, codePortalAccount, "Remove a portal account by revoking its portal access at its contact.")
	case errors.Is(err, useradmin.ErrConfirmation):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "confirm_email",
			Detail: "The e-mail address does not match the account.",
		})
	case errors.As(err, &pe):
		writePolicyProblem(w, r, pe)
	case errors.Is(err, useradmin.ErrInvalidRole), errors.Is(err, useradmin.ErrPortalRole),
		errors.Is(err, auth.ErrInvalidEmail), errors.Is(err, auth.ErrInvalidDisplayName):
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
	default:
		a.log.ErrorContext(r.Context(), "user administration failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

// parseAdminRole accepts the roles administrators may assign: internal ones
// only. Portal accounts come from client contacts. Validation of
// the requested value, not an access decision about the caller.
func parseAdminRole(s string) (identity.Role, bool) {
	r, ok := identity.ParseRole(s)
	return r, ok && identity.SurfaceInternal.Allows(r) // nosemgrep: pentmax.go.permission-check-outside-policy
}

func adminUser(u useradmin.User) internalapi.AdminUser {
	return internalapi.AdminUser{
		Id: u.ID, Email: u.Email, DisplayName: u.DisplayName, Role: internalapi.AdminUserRole(u.Role),
		Active: u.Active(), HasPassword: u.HasPassword, PasswordChangeRequired: u.MustChangePassword, MfaEnabled: u.HasMFA,
		FailedLogins: int(u.FailedLogins), LockedUntil: u.LockedUntil, LastLoginAt: u.LastLoginAt,
		DeactivatedAt: u.DeactivatedAt, RemovedAt: u.RemovedAt, CreatedAt: u.CreatedAt,
	}
}
