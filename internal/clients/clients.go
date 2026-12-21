// Package clients manages clients (organizations Pentmax tests for) and
// their contacts (people at a client).
//
// Invariants enforced here, not in the callers:
//
//   - Input is normalized and validated (validate package, auth.NormalizeEmail
//     for addresses); a contact address is unique across all contacts.
//
//   - Changes require the version the caller last saw (optimistic
//     concurrency); a stale version fails with ErrVersionMismatch
//     and changes nothing.
//
//   - A contact with a portal account keeps its address (it is the login
//     identifier) and cannot be deleted; neither can its client
//     (ErrPortalAccess). Links are created by portal invitations.
//
//   - Every change is audited in the same transaction. Events
//     carry identifiers and the names of changed fields, never values:
//     contact details are personal data, the audit log is append-only.
//
//   - A client with engagements cannot be deleted (ErrClientInUse).
//
// Authorization: the route policies decide who may call which function
// (changes: admins only). Every function takes the caller's query scope:
// reads return only clients within it, changes refuse
// clients outside it with ErrNotFound, and the internal notes are returned
// only to scopes that may read them (policy.InternalScope.ClientNotes).
package clients

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits of the stored fields, in characters (the API spec states the same).
const (
	MaxName  = 200
	MaxTitle = 200
	MaxNotes = 10000
	MaxPhone = 50
	// MaxClients bounds List. Pentmax targets small teams; a
	// larger directory needs pagination first.
	MaxClients = 1000
)

var (
	// ErrNotFound means there is no such client, or no such contact at this
	// client.
	ErrNotFound = errors.New("client or contact not found")
	// ErrVersionMismatch means the object changed since the caller read it.
	ErrVersionMismatch = errors.New("the object was changed in the meantime")
	// ErrEmailTaken means another contact has the e-mail address.
	ErrEmailTaken = errors.New("contact e-mail address already in use")
	// ErrPortalAccess means the change would detach a portal account from
	// its contact: changing the address of a contact with portal access, or
	// deleting such a contact or its client.
	ErrPortalAccess = errors.New("the contact has portal access")
	// ErrClientInUse means the client has engagements, which keep it.
	ErrClientInUse = errors.New("the client has engagements")
)

// FieldError reports an input field that is not valid.
type FieldError struct {
	// Field is the API name of the field, e.g. "email".
	Field string
}

func (e *FieldError) Error() string { return "invalid value for " + e.Field }

// Summary is a client in the directory list.
type Summary struct {
	ID           id.ID
	Name         string
	ContactCount int
	Version      uint32
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Client is a client with its contacts.
type Client struct {
	ID   id.ID
	Name string
	// Notes is nil when the caller's scope may not read them.
	Notes     *string
	Version   uint32
	CreatedAt time.Time
	UpdatedAt time.Time
	Contacts  []Contact
}

// Contact is a person at a client.
type Contact struct {
	ID       id.ID
	ClientID id.ID
	Name     string
	Title    string
	// Email is empty for contacts without an address.
	Email string
	Phone string
	Notes string
	// PortalAccess: the contact is linked to a portal account.
	PortalAccess bool
	// InvitationExpiresAt is set while a portal invitation is pending.
	InvitationExpiresAt *time.Time
	Version             uint32
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// ClientInput is the full editable state of a client.
type ClientInput struct {
	Name  string
	Notes string
}

// ContactInput is the full editable state of a contact. Empty optional
// fields clear the stored value.
type ContactInput struct {
	Name  string
	Title string
	Email string
	Phone string
	Notes string
}

// Service manages clients and contacts.
type Service struct {
	q     *store.Queries
	audit audit.Auditor
}

// Options are the dependencies of a Service.
type Options struct {
	DB *sql.DB
	// Audit records every change in the change's transaction and refused
	// attempts best-effort.
	Audit audit.Auditor
}

// New returns a client service.
func New(o Options) *Service {
	return &Service{q: store.New(o.DB), audit: o.Audit}
}

// List returns the clients within the scope, ordered by name (at most
// MaxClients).
func (s *Service) List(ctx context.Context, sc policy.InternalScope) ([]Summary, error) {
	rows, err := s.q.ListClients(ctx, store.ListClientsParams{ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxClients})
	if err != nil {
		return nil, fmt.Errorf("listing clients: %w", err)
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		out = append(out, Summary{
			ID: r.ID, Name: r.Name, ContactCount: int(r.ContactCount), Version: r.Version,
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

// Get returns a client within the scope with its contacts ordered by name.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, cid id.ID) (Client, error) {
	return get(ctx, s.q, sc, cid)
}

// getRow reads a client through the scope; outside it, the client does not
// exist.
func getRow(ctx context.Context, q *store.Queries, sc policy.InternalScope, cid id.ID) (store.Client, error) {
	row, err := q.GetClient(ctx, store.GetClientParams{ID: cid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return row, ErrNotFound
	}
	if err != nil {
		return row, fmt.Errorf("reading client: %w", err)
	}
	return row, nil
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, cid id.ID) (Client, error) {
	row, err := getRow(ctx, q, sc, cid)
	if err != nil {
		return Client{}, err
	}
	rows, err := q.ListContacts(ctx, cid)
	if err != nil {
		return Client{}, fmt.Errorf("listing contacts: %w", err)
	}
	c := Client{
		ID: row.ID, Name: row.Name, Version: row.Version,
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt, Contacts: make([]Contact, 0, len(rows)),
	}
	if sc.ClientNotes() {
		notes := row.Notes
		c.Notes = &notes
	}
	for _, r := range rows {
		c.Contacts = append(c.Contacts, toContact(r))
	}
	return c, nil
}

// Create creates a client.
func (s *Service) Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, in ClientInput) (Client, error) {
	v, err := normalizeClient(in)
	if err != nil {
		return Client{}, err
	}
	cid, err := id.New()
	if err != nil {
		return Client{}, err
	}
	var out Client
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := q.CreateClient(ctx, store.CreateClientParams{ID: cid, Name: v.Name, Notes: v.Notes}); err != nil {
			return fmt.Errorf("creating client: %w", err)
		}
		record(a.Event(audit.ActionClientCreate, audit.OutcomeSuccess, cid, fieldsDetail("fields", setClientFields(v))))
		out, err = get(ctx, q, sc, cid)
		return err
	})
	return out, err
}

// Update replaces name and notes of a client last read at version.
func (s *Service) Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid id.ID, version uint32, in ClientInput) (Client, error) {
	v, err := normalizeClient(in)
	if err != nil {
		return Client{}, err
	}
	var out Client
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockClient(ctx, q, sc, cid, version); err != nil {
			return err
		}
		before, err := getRow(ctx, q, sc, cid)
		if err != nil {
			return err
		}
		var changed []string
		if v.Name != before.Name {
			changed = append(changed, "name")
		}
		if v.Notes != before.Notes {
			changed = append(changed, "notes")
		}
		if len(changed) > 0 { // an unchanged save keeps the version
			if err := q.UpdateClient(ctx, store.UpdateClientParams{Name: v.Name, Notes: v.Notes, ID: cid}); err != nil {
				return fmt.Errorf("updating client: %w", err)
			}
			record(a.Event(audit.ActionClientUpdate, audit.OutcomeSuccess, cid, fieldsDetail("changed", changed)))
		}
		out, err = get(ctx, q, sc, cid)
		return err
	})
	return out, err
}

// Delete deletes a client last read at version, together with its
// contacts. Clients with a portal contact are refused (ErrPortalAccess).
func (s *Service) Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid id.ID, version uint32) error {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockClient(ctx, q, sc, cid, version); err != nil {
			return err
		}
		portal, err := q.LockClientPortalContacts(ctx, cid)
		if err != nil {
			return fmt.Errorf("checking portal contacts: %w", err)
		}
		if portal > 0 {
			return ErrPortalAccess
		}
		// Creating an engagement checks the client's foreign key, which waits
		// for the lock held here, so no engagement appears after this count.
		engagements, err := q.CountClientEngagements(ctx, id.NullID{ID: cid, Valid: true})
		if err != nil {
			return fmt.Errorf("checking engagements: %w", err)
		}
		if engagements > 0 {
			return ErrClientInUse
		}
		contacts, err := q.ListContacts(ctx, cid)
		if err != nil {
			return fmt.Errorf("listing contacts: %w", err)
		}
		if err := q.DeleteClient(ctx, cid); err != nil {
			return fmt.Errorf("deleting client: %w", err)
		}
		record(a.Event(audit.ActionClientDelete, audit.OutcomeSuccess, cid,
			map[string]string{"contacts_deleted": fmt.Sprint(len(contacts))}))
		return nil
	})
	switch {
	case errors.Is(err, ErrPortalAccess):
		s.audit.Record(ctx, a.Event(audit.ActionClientDelete, audit.OutcomeDenied, cid, map[string]string{"reason": "portal_access"}))
	case errors.Is(err, ErrClientInUse):
		s.audit.Record(ctx, a.Event(audit.ActionClientDelete, audit.OutcomeDenied, cid, map[string]string{"reason": "client_in_use"}))
	}
	return err
}

// CreateContact adds a contact to a client.
func (s *Service) CreateContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid id.ID, in ContactInput) (Contact, error) {
	v, err := normalizeContact(in)
	if err != nil {
		return Contact{}, err
	}
	kid, err := id.New()
	if err != nil {
		return Contact{}, err
	}
	var out Contact
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		// Locking the client serializes with its deletion.
		if err := lockVisibleClient(ctx, q, sc, cid); err != nil {
			return err
		}
		err := q.CreateContact(ctx, store.CreateContactParams{
			ID: kid, ClientID: cid, Name: v.Name, Title: v.Title, Email: nullString(v.Email), Phone: v.Phone, Notes: v.Notes,
		})
		if err != nil {
			return contactWriteError("creating contact", err)
		}
		details := fieldsDetail("fields", setContactFields(v))
		details["client_id"] = cid.String()
		record(a.Event(audit.ActionContactCreate, audit.OutcomeSuccess, kid, details))
		out, err = getContact(ctx, q, cid, kid)
		return err
	})
	return out, err
}

// UpdateContact replaces the fields of a contact last read at version.
func (s *Service) UpdateContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID, version uint32, in ContactInput) (Contact, error) {
	v, err := normalizeContact(in)
	if err != nil {
		return Contact{}, err
	}
	var out Contact
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockVisibleClient(ctx, q, sc, cid); err != nil {
			return err
		}
		if _, err := lockContact(ctx, q, cid, kid, version); err != nil {
			return err
		}
		before, err := q.GetContact(ctx, store.GetContactParams{ID: kid, ClientID: cid})
		if err != nil {
			return fmt.Errorf("reading contact: %w", err)
		}
		changed := changedContactFields(before, v)
		if slices.Contains(changed, "email") && before.UserID.Valid {
			// The address is the login identifier of the portal account.
			return ErrPortalAccess
		}
		if len(changed) > 0 {
			err := q.UpdateContact(ctx, store.UpdateContactParams{
				Name: v.Name, Title: v.Title, Email: nullString(v.Email), Phone: v.Phone, Notes: v.Notes, ID: kid, ClientID: cid,
			})
			if err != nil {
				return contactWriteError("updating contact", err)
			}
			details := fieldsDetail("changed", changed)
			details["client_id"] = cid.String()
			if slices.Contains(changed, "email") {
				// An invitation is for an address; one made for the old address
				// must not create an account with the new one.
				n, err := q.DeletePortalInvitation(ctx, kid)
				if err != nil {
					return fmt.Errorf("deleting portal invitation: %w", err)
				}
				if n > 0 {
					details["invitation_cancelled"] = "true"
				}
			}
			record(a.Event(audit.ActionContactUpdate, audit.OutcomeSuccess, kid, details))
		}
		out, err = getContact(ctx, q, cid, kid)
		return err
	})
	if errors.Is(err, ErrPortalAccess) {
		s.audit.Record(ctx, a.Event(audit.ActionContactUpdate, audit.OutcomeDenied, kid,
			map[string]string{"client_id": cid.String(), "reason": "portal_access"}))
	}
	return out, err
}

// DeleteContact deletes a contact last read at version. Contacts with a
// portal account are refused (ErrPortalAccess).
func (s *Service) DeleteContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID, version uint32) error {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockVisibleClient(ctx, q, sc, cid); err != nil {
			return err
		}
		row, err := lockContact(ctx, q, cid, kid, version)
		if err != nil {
			return err
		}
		if row.UserID.Valid {
			return ErrPortalAccess
		}
		if err := q.DeleteContact(ctx, store.DeleteContactParams{ID: kid, ClientID: cid}); err != nil {
			return fmt.Errorf("deleting contact: %w", err)
		}
		record(a.Event(audit.ActionContactDelete, audit.OutcomeSuccess, kid, map[string]string{"client_id": cid.String()}))
		return nil
	})
	if errors.Is(err, ErrPortalAccess) {
		s.audit.Record(ctx, a.Event(audit.ActionContactDelete, audit.OutcomeDenied, kid,
			map[string]string{"client_id": cid.String(), "reason": "portal_access"}))
	}
	return err
}

// lockClient locks a client within the scope and checks the caller's
// version.
func lockClient(ctx context.Context, q *store.Queries, sc policy.InternalScope, cid id.ID, version uint32) error {
	row, err := q.LockClient(ctx, cid)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking client: %w", err)
	}
	// Outside the scope the client does not exist, whatever the version.
	if _, err := getRow(ctx, q, sc, cid); err != nil {
		return err
	}
	if row.Version != version {
		return ErrVersionMismatch
	}
	return nil
}

// lockVisibleClient locks a client within the scope (for changes of its
// contacts, which do not depend on the client's version).
func lockVisibleClient(ctx context.Context, q *store.Queries, sc policy.InternalScope, cid id.ID) error {
	if _, err := q.LockClient(ctx, cid); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("locking client: %w", err)
	}
	_, err := getRow(ctx, q, sc, cid)
	return err
}

// lockContact locks a contact of a client and checks the caller's version.
func lockContact(ctx context.Context, q *store.Queries, cid, kid id.ID, version uint32) (store.LockContactRow, error) {
	row, err := q.LockContact(ctx, store.LockContactParams{ID: kid, ClientID: cid})
	if errors.Is(err, sql.ErrNoRows) {
		return row, ErrNotFound
	}
	if err != nil {
		return row, fmt.Errorf("locking contact: %w", err)
	}
	if row.Version != version {
		return row, ErrVersionMismatch
	}
	return row, nil
}

func getContact(ctx context.Context, q *store.Queries, cid, kid id.ID) (Contact, error) {
	r, err := q.GetContact(ctx, store.GetContactParams{ID: kid, ClientID: cid})
	if errors.Is(err, sql.ErrNoRows) {
		return Contact{}, ErrNotFound
	}
	if err != nil {
		return Contact{}, fmt.Errorf("reading contact: %w", err)
	}
	return toContact(store.ListContactsRow(r)), nil
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}

func normalizeClient(in ClientInput) (ClientInput, error) {
	var ok bool
	if in.Name, ok = validate.Line(in.Name, 1, MaxName); !ok {
		return in, &FieldError{Field: "name"}
	}
	if in.Notes, ok = validate.Text(in.Notes, MaxNotes); !ok {
		return in, &FieldError{Field: "notes"}
	}
	return in, nil
}

func normalizeContact(in ContactInput) (ContactInput, error) {
	var ok bool
	if in.Name, ok = validate.Line(in.Name, 1, MaxName); !ok {
		return in, &FieldError{Field: "name"}
	}
	if in.Title, ok = validate.Line(in.Title, 0, MaxTitle); !ok {
		return in, &FieldError{Field: "title"}
	}
	if strings.TrimSpace(in.Email) == "" {
		in.Email = ""
	} else if in.Email, ok = auth.NormalizeEmail(in.Email); !ok {
		return in, &FieldError{Field: "email"}
	}
	if in.Phone, ok = validate.Phone(in.Phone, MaxPhone); !ok {
		return in, &FieldError{Field: "phone"}
	}
	if in.Notes, ok = validate.Text(in.Notes, MaxNotes); !ok {
		return in, &FieldError{Field: "notes"}
	}
	return in, nil
}

// setClientFields names the non-empty fields of a new client.
func setClientFields(v ClientInput) []string {
	fields := []string{"name"}
	if v.Notes != "" {
		fields = append(fields, "notes")
	}
	return fields
}

// setContactFields names the non-empty fields of a new contact.
func setContactFields(v ContactInput) []string {
	fields := []string{"name"}
	for _, f := range []struct {
		name, value string
	}{{"title", v.Title}, {"email", v.Email}, {"phone", v.Phone}, {"notes", v.Notes}} {
		if f.value != "" {
			fields = append(fields, f.name)
		}
	}
	return fields
}

func changedContactFields(before store.GetContactRow, v ContactInput) []string {
	var changed []string
	for _, f := range []struct {
		name     string
		old, new string
	}{
		{"name", before.Name, v.Name},
		{"title", before.Title, v.Title},
		{"email", before.Email.String, v.Email},
		{"phone", before.Phone, v.Phone},
		{"notes", before.Notes, v.Notes},
	} {
		if f.old != f.new {
			changed = append(changed, f.name)
		}
	}
	return changed
}

// fieldsDetail is the audit detail listing field names, never values.
func fieldsDetail(key string, fields []string) map[string]string {
	return map[string]string{key: strings.Join(fields, ",")}
}

// mysqlDuplicateEntry is ER_DUP_ENTRY.
const mysqlDuplicateEntry = 1062

// contactWriteError maps the unique address index to ErrEmailTaken.
func contactWriteError(op string, err error) error {
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == mysqlDuplicateEntry && strings.Contains(me.Message, "uq_client_contacts_email") {
		return ErrEmailTaken
	}
	return fmt.Errorf("%s: %w", op, err)
}

func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

func toContact(r store.ListContactsRow) Contact {
	c := Contact{
		ID: r.ID, ClientID: r.ClientID, Name: r.Name, Title: r.Title, Email: r.Email.String,
		Phone: r.Phone, Notes: r.Notes, PortalAccess: r.UserID.Valid, Version: r.Version,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
	if r.InvitationExpiresAt.Valid {
		at := r.InvitationExpiresAt.Time
		c.InvitationExpiresAt = &at
	}
	return c
}
