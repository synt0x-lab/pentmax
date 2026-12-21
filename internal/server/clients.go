package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// ClientAdmin manages clients and contacts (clients.Service).
type ClientAdmin interface {
	List(ctx context.Context, sc policy.InternalScope) ([]clients.Summary, error)
	Get(ctx context.Context, sc policy.InternalScope, cid id.ID) (clients.Client, error)
	Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, in clients.ClientInput) (clients.Client, error)
	Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid id.ID, version uint32, in clients.ClientInput) (clients.Client, error)
	Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid id.ID, version uint32) error
	CreateContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid id.ID, in clients.ContactInput) (clients.Contact, error)
	UpdateContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID, version uint32, in clients.ContactInput) (clients.Contact, error)
	DeleteContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID, version uint32) error
}

// noClients is used without a database (unit tests): no clients exist.
type noClients struct{}

var errNoClients = errors.New("client administration not configured")

func (noClients) List(context.Context, policy.InternalScope) ([]clients.Summary, error) {
	return nil, nil
}

func (noClients) Get(context.Context, policy.InternalScope, id.ID) (clients.Client, error) {
	return clients.Client{}, clients.ErrNotFound
}

func (noClients) Create(context.Context, policy.InternalScope, audit.Actor, clients.ClientInput) (clients.Client, error) {
	return clients.Client{}, errNoClients
}

func (noClients) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, clients.ClientInput) (clients.Client, error) {
	return clients.Client{}, clients.ErrNotFound
}

func (noClients) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32) error {
	return clients.ErrNotFound
}

func (noClients) CreateContact(context.Context, policy.InternalScope, audit.Actor, id.ID, clients.ContactInput) (clients.Contact, error) {
	return clients.Contact{}, clients.ErrNotFound
}

func (noClients) UpdateContact(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, clients.ContactInput) (clients.Contact, error) {
	return clients.Contact{}, clients.ErrNotFound
}

func (noClients) DeleteContact(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	return clients.ErrNotFound
}

// clientsAPI implements the /clients endpoints of the internal API. Reads
// are open to internal users and scoped (pentesters: the clients of their
// engagements); changes are behind policy.Admin.
type clientsAPI struct {
	clients ClientAdmin
	log     *slog.Logger
}

func (a *clientsAPI) list(w http.ResponseWriter, r *http.Request) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := a.clients.List(r.Context(), sc)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ClientList{Clients: make([]internalapi.ClientSummary, 0, len(list))}
	for _, c := range list {
		out.Clients = append(out.Clients, internalapi.ClientSummary{
			Id: c.ID, Name: c.Name, ContactCount: c.ContactCount, Version: int(c.Version),
			CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *clientsAPI) get(w http.ResponseWriter, r *http.Request, cid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	c, err := a.clients.Get(r.Context(), sc, cid)
	a.respondClient(w, r, http.StatusOK, c, err)
}

func (a *clientsAPI) create(w http.ResponseWriter, r *http.Request) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ClientInput
	if !decodeJSON(w, r, &req) {
		return
	}
	c, err := a.clients.Create(r.Context(), sc, actorOf(r), clientInput(req))
	a.respondClient(w, r, http.StatusCreated, c, err)
}

func (a *clientsAPI) update(w http.ResponseWriter, r *http.Request, cid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ClientInput
	if !decodeJSON(w, r, &req) {
		return
	}
	c, err := a.clients.Update(r.Context(), sc, actorOf(r), cid, version, clientInput(req))
	a.respondClient(w, r, http.StatusOK, c, err)
}

func (a *clientsAPI) delete(w http.ResponseWriter, r *http.Request, cid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.clients.Delete(r.Context(), sc, actorOf(r), cid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *clientsAPI) createContact(w http.ResponseWriter, r *http.Request, cid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ContactInput
	if !decodeJSON(w, r, &req) {
		return
	}
	c, err := a.clients.CreateContact(r.Context(), sc, actorOf(r), cid, contactInput(req))
	a.respondContact(w, r, http.StatusCreated, c, err)
}

func (a *clientsAPI) updateContact(w http.ResponseWriter, r *http.Request, cid, kid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.ContactInput
	if !decodeJSON(w, r, &req) {
		return
	}
	c, err := a.clients.UpdateContact(r.Context(), sc, actorOf(r), cid, kid, version, contactInput(req))
	a.respondContact(w, r, http.StatusOK, c, err)
}

func (a *clientsAPI) deleteContact(w http.ResponseWriter, r *http.Request, cid, kid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.clients.DeleteContact(r.Context(), sc, actorOf(r), cid, kid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// etagPattern is the only accepted If-Match value: one strong ETag of a
// version. Lists, weak tags and "*" are refused: a change must
// name the version it is based on.
var etagPattern = regexp.MustCompile(`^"([1-9][0-9]{0,9})"$`)

// requireVersion reads the version from If-Match. Without the header it
// answers 428, with a malformed one 400.
func requireVersion(w http.ResponseWriter, r *http.Request, ifMatch *string) (uint32, bool) {
	if ifMatch == nil {
		writeProblemCode(w, r, http.StatusPreconditionRequired, codePreconditionRequired,
			"Send the ETag of the version you changed in If-Match.")
		return 0, false
	}
	m := etagPattern.FindStringSubmatch(*ifMatch)
	if m == nil {
		writeProblem(w, r, http.StatusBadRequest, "Invalid If-Match header.")
		return 0, false
	}
	v, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "Invalid If-Match header.")
		return 0, false
	}
	return uint32(v), true
}

func setETag(w http.ResponseWriter, version uint32) {
	w.Header().Set("ETag", `"`+strconv.FormatUint(uint64(version), 10)+`"`)
}

func (a *clientsAPI) respondClient(w http.ResponseWriter, r *http.Request, status int, c clients.Client, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.Client{
		Id: c.ID, Name: c.Name, Notes: c.Notes, Version: int(c.Version),
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt, Contacts: make([]internalapi.Contact, 0, len(c.Contacts)),
	}
	for _, k := range c.Contacts {
		out.Contacts = append(out.Contacts, apiContact(k))
	}
	setETag(w, c.Version)
	writeJSON(w, status, out)
}

func (a *clientsAPI) respondContact(w http.ResponseWriter, r *http.Request, status int, c clients.Contact, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, c.Version)
	writeJSON(w, status, apiContact(c))
}

// writeError maps clients errors to problem responses. Messages are fixed
// strings; error texts never reach the client.
func (a *clientsAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var fe *clients.FieldError
	switch {
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, clients.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, clients.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, clients.ErrEmailTaken):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codeEmailTaken, Field: "email",
			Detail: "Another contact has this e-mail address.",
		})
	case errors.Is(err, clients.ErrClientInUse):
		writeProblemCode(w, r, http.StatusConflict, codeClientInUse,
			"The client has engagements; delete them first.")
	case errors.Is(err, clients.ErrPortalAccess):
		writeProblemCode(w, r, http.StatusConflict, codePortalAccess,
			"The contact has portal access; its e-mail address cannot change and it cannot be deleted.")
	default:
		a.log.ErrorContext(r.Context(), "client administration failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func clientInput(req internalapi.ClientInput) clients.ClientInput {
	return clients.ClientInput{Name: req.Name, Notes: deref(req.Notes)}
}

func contactInput(req internalapi.ContactInput) clients.ContactInput {
	return clients.ContactInput{
		Name: req.Name, Title: deref(req.Title), Email: deref(req.Email), Phone: deref(req.Phone), Notes: deref(req.Notes),
	}
}

func apiContact(c clients.Contact) internalapi.Contact {
	out := internalapi.Contact{
		Id: c.ID, ClientId: c.ClientID, Name: c.Name, Title: c.Title, Phone: c.Phone, Notes: c.Notes,
		PortalAccess: c.PortalAccess, PortalInvitationExpiresAt: c.InvitationExpiresAt, Version: int(c.Version),
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
	if c.Email != "" {
		email := c.Email
		out.Email = &email
	}
	return out
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
