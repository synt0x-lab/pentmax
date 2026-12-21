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
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/vault"
)

// VaultAdmin manages the credential vault (vault.Service). Engagement
// functions take the caller's internal or portal query scope.
type VaultAdmin interface {
	List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]vault.Entry, error)
	Get(ctx context.Context, sc policy.InternalScope, eid, vid id.ID) (vault.Entry, error)
	Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in vault.Input) (vault.Entry, error)
	Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, vid id.ID, version uint32, in vault.Input) (vault.Entry, error)
	Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, vid id.ID, version uint32) error
	Reveal(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, vid id.ID) (config.Secret, error)

	PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]vault.Entry, error)
	PortalCreate(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid id.ID, in vault.Input) (vault.Entry, error)
	PortalUpdate(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, vid id.ID, version uint32, in vault.Input) (vault.Entry, error)
	PortalDelete(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, vid id.ID, version uint32) error
}

// noVault is used without a database (unit tests): nothing exists.
type noVault struct{}

func (noVault) List(context.Context, policy.InternalScope, id.ID) ([]vault.Entry, error) {
	return nil, vault.ErrNotFound
}

func (noVault) Get(context.Context, policy.InternalScope, id.ID, id.ID) (vault.Entry, error) {
	return vault.Entry{}, vault.ErrNotFound
}

func (noVault) Create(context.Context, policy.InternalScope, audit.Actor, id.ID, vault.Input) (vault.Entry, error) {
	return vault.Entry{}, vault.ErrNotFound
}

func (noVault) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, vault.Input) (vault.Entry, error) {
	return vault.Entry{}, vault.ErrNotFound
}

func (noVault) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return vault.ErrNotFound
}

func (noVault) Reveal(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (config.Secret, error) {
	return config.Secret{}, vault.ErrNotFound
}

func (noVault) PortalList(context.Context, policy.PortalScope, id.ID) ([]vault.Entry, error) {
	return nil, vault.ErrNotFound
}

func (noVault) PortalCreate(context.Context, policy.PortalScope, audit.Actor, id.ID, vault.Input) (vault.Entry, error) {
	return vault.Entry{}, vault.ErrNotFound
}

func (noVault) PortalUpdate(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID, uint32, vault.Input) (vault.Entry, error) {
	return vault.Entry{}, vault.ErrNotFound
}

func (noVault) PortalDelete(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return vault.ErrNotFound
}

// vaultInput turns a request into a service input. The secret is wrapped
// at once, so that no later code path can print it.
func vaultInput(label, kind string, username, target, notes *string, expires *time.Time, secret *string) vault.Input {
	in := vault.Input{Label: label, Kind: kind, ExpiresAt: expires}
	if username != nil {
		in.Username = *username
	}
	if target != nil {
		in.Target = *target
	}
	if notes != nil {
		in.Notes = *notes
	}
	if secret != nil {
		s := config.NewSecret(*secret)
		in.Secret = &s
	}
	return in
}

// vaultAPI implements the vault routes of the internal API. The routes are
// open to internal users; the service limits them to engagements within
// their scope, and a reveal needs a recent re-authentication.
type vaultAPI struct {
	svc VaultAdmin
	now func() time.Time
	log *slog.Logger
}

func (a *vaultAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := a.svc.List(r.Context(), sc, eid)
	if err != nil {
		writeVaultError(w, r, a.log, err)
		return
	}
	out := internalapi.VaultEntryList{Entries: make([]internalapi.VaultEntry, 0, len(list))}
	for _, e := range list {
		out.Entries = append(out.Entries, internalVaultEntry(e))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *vaultAPI) get(w http.ResponseWriter, r *http.Request, eid, vid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	e, err := a.svc.Get(r.Context(), sc, eid, vid)
	a.respond(w, r, http.StatusOK, e, err)
}

func (a *vaultAPI) create(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.VaultEntryInput
	if !decodeJSON(w, r, &req) {
		return
	}
	e, err := a.svc.Create(r.Context(), sc, actorOf(r), eid,
		vaultInput(req.Label, string(req.Kind), req.Username, req.Target, req.Notes, req.ExpiresAt, req.Secret))
	a.respond(w, r, http.StatusCreated, e, err)
}

func (a *vaultAPI) update(w http.ResponseWriter, r *http.Request, eid, vid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.VaultEntryInput
	if !decodeJSON(w, r, &req) {
		return
	}
	e, err := a.svc.Update(r.Context(), sc, actorOf(r), eid, vid, version,
		vaultInput(req.Label, string(req.Kind), req.Username, req.Target, req.Notes, req.ExpiresAt, req.Secret))
	a.respond(w, r, http.StatusOK, e, err)
}

func (a *vaultAPI) delete(w http.ResponseWriter, r *http.Request, eid, vid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.svc.Delete(r.Context(), sc, actorOf(r), eid, vid, version); err != nil {
		writeVaultError(w, r, a.log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *vaultAPI) reveal(w http.ResponseWriter, r *http.Request, eid, vid id.ID) {
	w.Header().Set("Cache-Control", "no-store")
	if !requireRecentAuth(w, r, a.now) {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	s, err := a.svc.Reveal(r.Context(), sc, actorOf(r), eid, vid)
	if err != nil {
		writeVaultError(w, r, a.log, err)
		return
	}
	writeJSON(w, http.StatusOK, internalapi.VaultSecret{Secret: s.Reveal()})
}

func (a *vaultAPI) respond(w http.ResponseWriter, r *http.Request, status int, e vault.Entry, err error) {
	if err != nil {
		writeVaultError(w, r, a.log, err)
		return
	}
	setETag(w, e.Version)
	writeJSON(w, status, internalVaultEntry(e))
}

func internalVaultEntry(e vault.Entry) internalapi.VaultEntry {
	out := internalapi.VaultEntry{
		Id: e.ID, Label: e.Label, Kind: internalapi.VaultEntryKind(e.Kind), Username: e.Username, Target: e.Target,
		Notes: e.Notes, ExpiresAt: e.ExpiresAt, SecretSetAt: e.SecretSetAt, ShreddedAt: e.ShreddedAt,
		CreatedVia: internalapi.VaultEntryCreatedVia(e.CreatedVia), CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
		CreatedBy:      internalapi.UserRef{Id: e.CreatedBy.ID, DisplayName: e.CreatedBy.Name},
		UpdatedBy:      internalapi.UserRef{Id: e.UpdatedBy.ID, DisplayName: e.UpdatedBy.Name},
		LastRevealedAt: e.LastRevealedAt, Version: int64(e.Version),
	}
	if e.ShredReason != "" {
		reason := internalapi.VaultShredReason(e.ShredReason)
		out.ShredReason = &reason
	}
	if e.LastRevealedBy != nil {
		out.LastRevealedBy = &internalapi.UserRef{Id: e.LastRevealedBy.ID, DisplayName: e.LastRevealedBy.Name}
	}
	return out
}

// writeVaultError maps vault errors to problem responses with fixed texts.
// No text ever repeats the request, so a secret cannot come back in an
// error.
func writeVaultError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var ie *vault.InputError
	switch {
	case errors.As(err, &ie):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: ie.Field, Reason: ie.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, vault.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, vault.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, vault.ErrTooManyEntries):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyVaultEntries, "This engagement has too many vault entries.")
	case errors.Is(err, vault.ErrEngagementState):
		writeProblemCode(w, r, http.StatusConflict, codeEngagementState,
			"Credentials can be added and changed while the engagement is in scoping, ready, testing or retest.")
	case errors.Is(err, vault.ErrShredded):
		writeProblemCode(w, r, http.StatusConflict, codeVaultShredded, "The secret was shredded.")
	case errors.Is(err, vault.ErrTeamEntry):
		writeProblemCode(w, r, http.StatusConflict, codeTeamEntry, "The testing team recorded this entry.")
	default:
		log.ErrorContext(r.Context(), "vault request failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

// portalVaultAPI implements the vault routes of the portal API, through
// the portal query scope. It never returns a secret.
type portalVaultAPI struct {
	svc   VaultAdmin
	reads *portalReadsAPI
	log   *slog.Logger
}

func (a *portalVaultAPI) list(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	list, err := a.svc.PortalList(r.Context(), sc, eid)
	if err != nil {
		writeVaultError(w, r, a.log, err)
		return
	}
	out := portalapi.PortalVaultEntryList{Entries: make([]portalapi.PortalVaultEntry, 0, len(list))}
	for _, e := range list {
		out.Entries = append(out.Entries, portalVaultEntry(e))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *portalVaultAPI) create(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	var req portalapi.PortalVaultEntryInput
	if !decodeJSON(w, r, &req) {
		return
	}
	e, err := a.svc.PortalCreate(r.Context(), sc, actorOf(r), eid,
		vaultInput(req.Label, string(req.Kind), req.Username, req.Target, req.Notes, req.ExpiresAt, req.Secret))
	a.respond(w, r, http.StatusCreated, e, err)
}

func (a *portalVaultAPI) update(w http.ResponseWriter, r *http.Request, eid, vid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	var req portalapi.PortalVaultEntryInput
	if !decodeJSON(w, r, &req) {
		return
	}
	e, err := a.svc.PortalUpdate(r.Context(), sc, actorOf(r), eid, vid, version,
		vaultInput(req.Label, string(req.Kind), req.Username, req.Target, req.Notes, req.ExpiresAt, req.Secret))
	a.respond(w, r, http.StatusOK, e, err)
}

func (a *portalVaultAPI) delete(w http.ResponseWriter, r *http.Request, eid, vid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := a.reads.scope(w, r)
	if !ok {
		return
	}
	if err := a.svc.PortalDelete(r.Context(), sc, actorOf(r), eid, vid, version); err != nil {
		writeVaultError(w, r, a.log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *portalVaultAPI) respond(w http.ResponseWriter, r *http.Request, status int, e vault.Entry, err error) {
	if err != nil {
		writeVaultError(w, r, a.log, err)
		return
	}
	setETag(w, e.Version)
	writeJSON(w, status, portalVaultEntry(e))
}

func portalVaultEntry(e vault.Entry) portalapi.PortalVaultEntry {
	out := portalapi.PortalVaultEntry{
		Id: e.ID, Label: e.Label, Kind: portalapi.PortalVaultEntryKind(e.Kind), Username: e.Username, Target: e.Target,
		Notes: e.Notes, ExpiresAt: e.ExpiresAt, SecretSetAt: e.SecretSetAt, ShreddedAt: e.ShreddedAt,
		CreatedVia: portalapi.PortalVaultEntryCreatedVia(e.CreatedVia), CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
		Version: int64(e.Version), Editable: e.Editable,
	}
	if e.ShredReason != "" {
		reason := portalapi.PortalVaultEntryShredReason(e.ShredReason)
		out.ShredReason = &reason
	}
	return out
}
