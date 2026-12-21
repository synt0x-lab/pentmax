package roe

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Contact is an emergency contact of an engagement: whom to call when
// testing causes trouble. At least a phone number or an e-mail address is
// known.
type Contact struct {
	ID        id.ID
	Name      string
	Role      string
	Phone     string
	Email     string
	Notes     string
	Version   uint32
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ContactInput is a new or changed emergency contact.
type ContactInput struct {
	Name  string
	Role  string
	Phone string
	Email string
	Notes string
}

// ListContacts returns the emergency contacts of an engagement by name.
func (s *Service) ListContacts(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Contact, error) {
	if err := checkEngagement(ctx, s.q, sc, eid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListEmergencyContacts(ctx, store.ListEmergencyContactsParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxContacts,
	})
	if err != nil {
		return nil, fmt.Errorf("listing emergency contacts: %w", err)
	}
	out := make([]Contact, 0, len(rows))
	for _, r := range rows {
		out = append(out, Contact(r))
	}
	return out, nil
}

func getContact(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, cid id.ID) (Contact, error) {
	r, err := q.GetEmergencyContact(ctx, store.GetEmergencyContactParams{ID: cid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Contact{}, ErrNotFound
	}
	if err != nil {
		return Contact{}, fmt.Errorf("reading emergency contact: %w", err)
	}
	return Contact(r), nil
}

func normalizeContact(in ContactInput) (ContactInput, error) {
	var ok bool
	if in.Name, ok = validate.Line(in.Name, 0, MaxContactName); !ok {
		return in, fieldErr("name", ReasonInvalid)
	}
	if in.Name == "" {
		return in, fieldErr("name", ReasonRequired)
	}
	if in.Role, ok = validate.Line(in.Role, 0, MaxContactRole); !ok {
		return in, fieldErr("role", ReasonInvalid)
	}
	if in.Phone, ok = validate.Phone(in.Phone, MaxPhone); !ok {
		return in, fieldErr("phone", ReasonInvalid)
	}
	if strings.TrimSpace(in.Email) == "" {
		in.Email = ""
	} else if in.Email, ok = auth.NormalizeEmail(in.Email); !ok {
		return in, fieldErr("email", ReasonInvalid)
	}
	if in.Phone == "" && in.Email == "" {
		return in, fieldErr("phone", ReasonUnreachable)
	}
	if in.Notes, ok = validate.Text(in.Notes, MaxContactNotes); !ok {
		return in, fieldErr("notes", ReasonInvalid)
	}
	return in, nil
}

// CreateContact adds an emergency contact to an engagement.
func (s *Service) CreateContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in ContactInput) (Contact, error) {
	v, err := normalizeContact(in)
	if err != nil {
		return Contact{}, err
	}
	cid, err := id.New()
	if err != nil {
		return Contact{}, err
	}
	var out Contact
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if n, err := q.CountEmergencyContacts(ctx, eid); err != nil {
			return fmt.Errorf("counting emergency contacts: %w", err)
		} else if n >= MaxContacts {
			return ErrTooMany
		}
		if err := q.CreateEmergencyContact(ctx, store.CreateEmergencyContactParams{
			ID: cid, EngagementID: eid, Name: v.Name, Role: v.Role, Phone: v.Phone, Email: v.Email, Notes: v.Notes,
		}); err != nil {
			return fmt.Errorf("creating emergency contact: %w", err)
		}
		record(a.Event(audit.ActionEmergencyContactCreate, audit.OutcomeSuccess, eid, map[string]string{"contact_id": cid.String()}))
		out, err = getContact(ctx, q, sc, eid, cid)
		return err
	})
	return out, err
}

// UpdateContact replaces an emergency contact last read at version.
func (s *Service) UpdateContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, cid id.ID, version uint32,
	in ContactInput,
) (Contact, error) {
	v, err := normalizeContact(in)
	if err != nil {
		return Contact{}, err
	}
	var out Contact
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := q.LockEmergencyContact(ctx, store.LockEmergencyContactParams{ID: cid, EngagementID: eid})
		if err := lockRecord(err, before.Version, version, "emergency contact"); err != nil {
			return err
		}
		changed := changedFields(
			change{"name", v.Name != before.Name},
			change{"role", v.Role != before.Role},
			change{"phone", v.Phone != before.Phone},
			change{"email", v.Email != before.Email},
			change{"notes", v.Notes != before.Notes},
		)
		if changed != "" {
			if err := q.UpdateEmergencyContact(ctx, store.UpdateEmergencyContactParams{
				Name: v.Name, Role: v.Role, Phone: v.Phone, Email: v.Email, Notes: v.Notes, ID: cid, EngagementID: eid,
			}); err != nil {
				return fmt.Errorf("updating emergency contact: %w", err)
			}
			record(a.Event(audit.ActionEmergencyContactUpdate, audit.OutcomeSuccess, eid, map[string]string{
				"contact_id": cid.String(), "changed": changed,
			}))
		}
		out, err = getContact(ctx, q, sc, eid, cid)
		return err
	})
	return out, err
}

// DeleteContact deletes an emergency contact last read at version.
func (s *Service) DeleteContact(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, cid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := q.LockEmergencyContact(ctx, store.LockEmergencyContactParams{ID: cid, EngagementID: eid})
		if err := lockRecord(err, before.Version, version, "emergency contact"); err != nil {
			return err
		}
		if err := q.DeleteEmergencyContact(ctx, store.DeleteEmergencyContactParams{ID: cid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting emergency contact: %w", err)
		}
		record(a.Event(audit.ActionEmergencyContactDelete, audit.OutcomeSuccess, eid, map[string]string{"contact_id": cid.String()}))
		return nil
	})
}
