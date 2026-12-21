package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/roe"
)

// RulesAdmin manages the rules of engagement (roe.Service): authorizations,
// testing windows and emergency contacts. Every method takes the caller's
// query scope.
type RulesAdmin interface {
	ListAuthorizations(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]roe.Authorization, error)
	CreateAuthorization(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in roe.AuthorizationInput) (roe.Authorization, error)
	UpdateAuthorization(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, aid id.ID, version uint32,
		in roe.AuthorizationInput) (roe.Authorization, error)
	DeleteAuthorization(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, aid id.ID, version uint32) error

	ListWindows(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]roe.Window, error)
	CreateWindow(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in roe.WindowInput) (roe.Window, error)
	UpdateWindow(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, wid id.ID, version uint32, in roe.WindowInput) (roe.Window, error)
	DeleteWindow(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, wid id.ID, version uint32) error

	ListContacts(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]roe.Contact, error)
	CreateContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in roe.ContactInput) (roe.Contact, error)
	UpdateContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, cid id.ID, version uint32, in roe.ContactInput) (roe.Contact, error)
	DeleteContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, cid id.ID, version uint32) error
}

// noRules is used without a database (unit tests): no engagements exist.
type noRules struct{}

func (noRules) ListAuthorizations(context.Context, policy.InternalScope, id.ID) ([]roe.Authorization, error) {
	return nil, roe.ErrNotFound
}

func (noRules) CreateAuthorization(context.Context, policy.InternalScope, audit.Actor, id.ID, roe.AuthorizationInput) (roe.Authorization, error) {
	return roe.Authorization{}, roe.ErrNotFound
}

func (noRules) UpdateAuthorization(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32,
	roe.AuthorizationInput,
) (roe.Authorization, error) {
	return roe.Authorization{}, roe.ErrNotFound
}

func (noRules) DeleteAuthorization(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return roe.ErrNotFound
}

func (noRules) ListWindows(context.Context, policy.InternalScope, id.ID) ([]roe.Window, error) {
	return nil, roe.ErrNotFound
}

func (noRules) CreateWindow(context.Context, policy.InternalScope, audit.Actor, id.ID, roe.WindowInput) (roe.Window, error) {
	return roe.Window{}, roe.ErrNotFound
}

func (noRules) UpdateWindow(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, roe.WindowInput) (roe.Window, error) {
	return roe.Window{}, roe.ErrNotFound
}

func (noRules) DeleteWindow(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return roe.ErrNotFound
}

func (noRules) ListContacts(context.Context, policy.InternalScope, id.ID) ([]roe.Contact, error) {
	return nil, roe.ErrNotFound
}

func (noRules) CreateContact(context.Context, policy.InternalScope, audit.Actor, id.ID, roe.ContactInput) (roe.Contact, error) {
	return roe.Contact{}, roe.ErrNotFound
}

func (noRules) UpdateContact(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, roe.ContactInput) (roe.Contact, error) {
	return roe.Contact{}, roe.ErrNotFound
}

func (noRules) DeleteContact(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return roe.ErrNotFound
}

// rulesAPI implements the rules-of-engagement routes. Every route is open
// to internal users; the service limits them to engagements within their
// scope, so admins and the engagement's team may record them.
// Documents of authorizations are files (filesAPI) owned by the
// authorization.
type rulesAPI struct {
	rules RulesAdmin
	files *filesAPI
	log   *slog.Logger
}

// Authorizations.

func (a *rulesAPI) listAuthorizations(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	items, err := a.rules.ListAuthorizations(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.AuthorizationList{Items: make([]internalapi.Authorization, 0, len(items)), DocumentMaxBytes: a.files.files.MaxBytes()}
	for _, it := range items {
		out.Items = append(out.Items, apiAuthorization(it))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *rulesAPI) createAuthorization(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.AuthorizationInput
	if !decodeJSON(w, r, &req) {
		return
	}
	it, err := a.rules.CreateAuthorization(r.Context(), sc, actorOf(r), eid, authorizationInput(req))
	respondVersioned(a, w, r, http.StatusCreated, it, it.Version, err, apiAuthorization)
}

func (a *rulesAPI) updateAuthorization(w http.ResponseWriter, r *http.Request, eid, aid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.AuthorizationInput
	if !decodeJSON(w, r, &req) {
		return
	}
	it, err := a.rules.UpdateAuthorization(r.Context(), sc, actorOf(r), eid, aid, version, authorizationInput(req))
	respondVersioned(a, w, r, http.StatusOK, it, it.Version, err, apiAuthorization)
}

func (a *rulesAPI) deleteAuthorization(w http.ResponseWriter, r *http.Request, eid, aid id.ID, ifMatch *string) {
	a.deleteVersioned(w, r, ifMatch, func(sc policy.InternalScope, version uint32) error {
		return a.rules.DeleteAuthorization(r.Context(), sc, actorOf(r), eid, aid, version)
	})
}

// Testing windows.

func (a *rulesAPI) listWindows(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	items, err := a.rules.ListWindows(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.TestingWindowList{Items: make([]internalapi.TestingWindow, 0, len(items))}
	for _, it := range items {
		out.Items = append(out.Items, apiWindow(it))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *rulesAPI) createWindow(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.TestingWindowInput
	if !decodeJSON(w, r, &req) {
		return
	}
	it, err := a.rules.CreateWindow(r.Context(), sc, actorOf(r), eid, windowInput(req))
	respondVersioned(a, w, r, http.StatusCreated, it, it.Version, err, apiWindow)
}

func (a *rulesAPI) updateWindow(w http.ResponseWriter, r *http.Request, eid, wid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.TestingWindowInput
	if !decodeJSON(w, r, &req) {
		return
	}
	it, err := a.rules.UpdateWindow(r.Context(), sc, actorOf(r), eid, wid, version, windowInput(req))
	respondVersioned(a, w, r, http.StatusOK, it, it.Version, err, apiWindow)
}

func (a *rulesAPI) deleteWindow(w http.ResponseWriter, r *http.Request, eid, wid id.ID, ifMatch *string) {
	a.deleteVersioned(w, r, ifMatch, func(sc policy.InternalScope, version uint32) error {
		return a.rules.DeleteWindow(r.Context(), sc, actorOf(r), eid, wid, version)
	})
}

// Emergency contacts.

func (a *rulesAPI) listContacts(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	items, err := a.rules.ListContacts(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.EmergencyContactList{Items: make([]internalapi.EmergencyContact, 0, len(items))}
	for _, it := range items {
		out.Items = append(out.Items, apiEmergencyContact(it))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *rulesAPI) createContact(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.EmergencyContactInput
	if !decodeJSON(w, r, &req) {
		return
	}
	it, err := a.rules.CreateContact(r.Context(), sc, actorOf(r), eid, emergencyContactInput(req))
	respondVersioned(a, w, r, http.StatusCreated, it, it.Version, err, apiEmergencyContact)
}

func (a *rulesAPI) updateContact(w http.ResponseWriter, r *http.Request, eid, cid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.EmergencyContactInput
	if !decodeJSON(w, r, &req) {
		return
	}
	it, err := a.rules.UpdateContact(r.Context(), sc, actorOf(r), eid, cid, version, emergencyContactInput(req))
	respondVersioned(a, w, r, http.StatusOK, it, it.Version, err, apiEmergencyContact)
}

func (a *rulesAPI) deleteContact(w http.ResponseWriter, r *http.Request, eid, cid id.ID, ifMatch *string) {
	a.deleteVersioned(w, r, ifMatch, func(sc policy.InternalScope, version uint32) error {
		return a.rules.DeleteContact(r.Context(), sc, actorOf(r), eid, cid, version)
	})
}

// Shared helpers.

// respondVersioned writes a single record with its ETag, or the error.
func respondVersioned[T, A any](a *rulesAPI, w http.ResponseWriter, r *http.Request, status int, it T, version uint32,
	err error, render func(T) A,
) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, version)
	writeJSON(w, status, render(it))
}

func (a *rulesAPI) deleteVersioned(w http.ResponseWriter, r *http.Request, ifMatch *string,
	del func(sc policy.InternalScope, version uint32) error,
) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := del(sc, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeError maps rules-of-engagement errors to problem responses with
// fixed texts.
func (a *rulesAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *roe.FieldError
	switch {
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, roe.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, roe.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, roe.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The engagement has the maximum number of these records.")
	default:
		a.log.ErrorContext(r.Context(), "rules of engagement operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func authorizationInput(req internalapi.AuthorizationInput) roe.AuthorizationInput {
	return roe.AuthorizationInput{
		Type: string(req.Type), GrantedBy: req.GrantedBy, GrantedAt: req.GrantedAt,
		ValidFrom: req.ValidFrom, ValidUntil: req.ValidUntil, Notes: deref(req.Notes),
	}
}

func windowInput(req internalapi.TestingWindowInput) roe.WindowInput {
	return roe.WindowInput{StartsAt: req.StartsAt, EndsAt: req.EndsAt, Notes: deref(req.Notes)}
}

func emergencyContactInput(req internalapi.EmergencyContactInput) roe.ContactInput {
	return roe.ContactInput{
		Name: req.Name, Role: deref(req.Role), Phone: deref(req.Phone), Email: deref(req.Email), Notes: deref(req.Notes),
	}
}

func apiAuthorization(it roe.Authorization) internalapi.Authorization {
	docs := make([]internalapi.EngagementFile, 0, len(it.Documents))
	for _, d := range it.Documents {
		docs = append(docs, apiFile(d))
	}
	return internalapi.Authorization{
		Id: it.ID, Type: internalapi.AuthorizationType(it.Type), GrantedBy: it.GrantedBy, GrantedAt: it.GrantedAt,
		ValidFrom: it.ValidFrom, ValidUntil: it.ValidUntil, Notes: it.Notes, RecordedBy: it.RecordedBy,
		RecorderName: it.RecorderName, Documents: docs, Version: int(it.Version), CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
	}
}

func apiWindow(it roe.Window) internalapi.TestingWindow {
	return internalapi.TestingWindow{
		Id: it.ID, StartsAt: it.StartsAt, EndsAt: it.EndsAt, Notes: it.Notes, Version: int(it.Version),
		CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
	}
}

func apiEmergencyContact(it roe.Contact) internalapi.EmergencyContact {
	return internalapi.EmergencyContact{
		Id: it.ID, Name: it.Name, Role: it.Role, Phone: it.Phone, Email: it.Email, Notes: it.Notes,
		Version: int(it.Version), CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
	}
}

// documentOwner is the owner of an authorization's documents.
func documentOwner(aid id.ID) attachments.Owner { return attachments.AuthorizationDocuments(aid) }
