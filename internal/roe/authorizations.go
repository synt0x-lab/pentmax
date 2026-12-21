package roe

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// AuthorizationType is how the client granted the authorization.
// Every type satisfies the precondition of testing: a recorded verbal
// agreement is evidence, a missing record is none.
type AuthorizationType string

// Authorization types.
const (
	TypeSignedDocument AuthorizationType = "signed_document"
	TypeEmail          AuthorizationType = "email"
	TypeVerbal         AuthorizationType = "verbal"
	TypeOther          AuthorizationType = "other"
)

// AuthorizationTypes lists the types in display order.
var AuthorizationTypes = []AuthorizationType{TypeSignedDocument, TypeEmail, TypeVerbal, TypeOther}

// Authorization is a recorded authorization to test with its documents.
type Authorization struct {
	ID        id.ID
	Type      AuthorizationType
	GrantedBy string
	GrantedAt time.Time
	// ValidFrom and ValidUntil bound the validity; nil is open.
	ValidFrom    *time.Time
	ValidUntil   *time.Time
	Notes        string
	RecordedBy   id.ID
	RecorderName string
	// Documents are newest first.
	Documents []attachments.File
	Version   uint32
	CreatedAt time.Time
	UpdatedAt time.Time
}

// AuthorizationInput is a new or changed authorization.
type AuthorizationInput struct {
	Type       string
	GrantedBy  string
	GrantedAt  time.Time
	ValidFrom  *time.Time
	ValidUntil *time.Time
	Notes      string
}

// ListAuthorizations returns the authorizations of an engagement, most
// recently granted first, with their documents.
func (s *Service) ListAuthorizations(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Authorization, error) {
	if err := checkEngagement(ctx, s.q, sc, eid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListTestingAuthorizations(ctx, store.ListTestingAuthorizationsParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxAuthorizations,
	})
	if err != nil {
		return nil, fmt.Errorf("listing authorizations: %w", err)
	}
	docs, err := s.q.ListAuthorizationDocuments(ctx, store.ListAuthorizationDocumentsParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxAuthorizations * attachments.MaxDocuments,
	})
	if err != nil {
		return nil, fmt.Errorf("listing authorization documents: %w", err)
	}
	byAuth := map[id.ID][]attachments.File{}
	for _, d := range docs {
		if !d.AuthorizationID.Valid {
			continue
		}
		byAuth[d.AuthorizationID.ID] = append(byAuth[d.AuthorizationID.ID], attachments.File{
			ID: d.ID, Filename: d.Filename, ContentType: d.ContentType,
			Size:   int64(d.SizeBytes), //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
			SHA256: d.Sha256, UploadedBy: d.UploadedBy, UploaderName: d.UploaderName, CreatedAt: d.CreatedAt,
		})
	}
	out := make([]Authorization, 0, len(rows))
	for _, r := range rows {
		a := authorizationOf(store.GetTestingAuthorizationRow(r))
		if d := byAuth[r.ID]; d != nil {
			a.Documents = d
		}
		out = append(out, a)
	}
	return out, nil
}

func authorizationOf(r store.GetTestingAuthorizationRow) Authorization {
	return Authorization{
		ID: r.ID, Type: AuthorizationType(r.Kind), GrantedBy: r.GrantedBy, GrantedAt: r.GrantedAt.UTC(),
		ValidFrom: timePtr(r.ValidFrom), ValidUntil: timePtr(r.ValidUntil), Notes: r.Notes,
		RecordedBy: r.RecordedBy, RecorderName: r.RecorderName, Documents: []attachments.File{},
		Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

// getAuthorization reads one authorization with its documents.
func getAuthorization(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, aid id.ID) (Authorization, error) {
	r, err := q.GetTestingAuthorization(ctx, store.GetTestingAuthorizationParams{
		ID: aid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Authorization{}, ErrNotFound
	}
	if err != nil {
		return Authorization{}, fmt.Errorf("reading authorization: %w", err)
	}
	a := authorizationOf(r)
	docs, err := q.ListAttachments(ctx, store.ListAttachmentsParams{
		EngagementID: eid, Purpose: attachments.PurposeAuthorization, AuthorizationID: id.Optional(aid),
		ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: attachments.MaxDocuments,
	})
	if err != nil {
		return Authorization{}, fmt.Errorf("listing authorization documents: %w", err)
	}
	for _, d := range docs {
		a.Documents = append(a.Documents, attachments.File{
			ID: d.ID, Filename: d.Filename, ContentType: d.ContentType,
			Size:   int64(d.SizeBytes), //nolint:gosec // G115: sizes ≤ uploads.max_bytes.
			SHA256: d.Sha256, UploadedBy: d.UploadedBy, UploaderName: d.UploaderName, CreatedAt: d.CreatedAt,
		})
	}
	return a, nil
}

// authorizationValues is a normalized AuthorizationInput.
type authorizationValues struct {
	typ        AuthorizationType
	grantedBy  string
	grantedAt  time.Time
	validFrom  *time.Time
	validUntil *time.Time
	notes      string
}

func (s *Service) normalizeAuthorization(in AuthorizationInput) (authorizationValues, error) {
	var v authorizationValues
	typ := AuthorizationType(in.Type)
	if !slices.Contains(AuthorizationTypes, typ) {
		return v, fieldErr("type", ReasonUnknownType)
	}
	v.typ = typ
	var ok bool
	if v.grantedBy, ok = validate.Line(in.GrantedBy, 0, MaxGrantedBy); !ok {
		return v, fieldErr("granted_by", ReasonInvalid)
	}
	if v.grantedBy == "" {
		return v, fieldErr("granted_by", ReasonRequired)
	}
	var err error
	if v.grantedAt, err = instant(in.GrantedAt, "granted_at"); err != nil {
		return v, err
	}
	if v.grantedAt.After(s.now().Add(grantSkew)) {
		return v, fieldErr("granted_at", ReasonFuture)
	}
	if v.validFrom, err = optionalInstant(in.ValidFrom, "valid_from"); err != nil {
		return v, err
	}
	if v.validUntil, err = optionalInstant(in.ValidUntil, "valid_until"); err != nil {
		return v, err
	}
	if v.validFrom != nil && v.validUntil != nil && !v.validUntil.After(*v.validFrom) {
		return v, fieldErr("valid_until", ReasonOrder)
	}
	if v.notes, ok = validate.Text(in.Notes, MaxAuthorizationNotes); !ok {
		return v, fieldErr("notes", ReasonInvalid)
	}
	return v, nil
}

// authorizationDetails are the audit details of an authorization's values:
// the type and the times, never who granted it or the notes.
func authorizationDetails(aid id.ID, v authorizationValues) map[string]string {
	return map[string]string{
		"authorization_id": aid.String(), "type": string(v.typ),
		"granted_at": timeDetail(&v.grantedAt), "valid_from": timeDetail(v.validFrom), "valid_until": timeDetail(v.validUntil),
	}
}

// CreateAuthorization records an authorization for an engagement.
func (s *Service) CreateAuthorization(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID,
	in AuthorizationInput,
) (Authorization, error) {
	v, err := s.normalizeAuthorization(in)
	if err != nil {
		return Authorization{}, err
	}
	aid, err := id.New()
	if err != nil {
		return Authorization{}, err
	}
	var out Authorization
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if n, err := q.CountTestingAuthorizations(ctx, eid); err != nil {
			return fmt.Errorf("counting authorizations: %w", err)
		} else if n >= MaxAuthorizations {
			return ErrTooMany
		}
		if err := q.CreateTestingAuthorization(ctx, store.CreateTestingAuthorizationParams{
			ID: aid, EngagementID: eid, Kind: string(v.typ), GrantedBy: v.grantedBy, GrantedAt: v.grantedAt,
			ValidFrom: nullTime(v.validFrom), ValidUntil: nullTime(v.validUntil), Notes: v.notes, RecordedBy: a.UserID,
		}); err != nil {
			return fmt.Errorf("creating authorization: %w", err)
		}
		record(a.Event(audit.ActionAuthorizationCreate, audit.OutcomeSuccess, eid, authorizationDetails(aid, v)))
		out, err = getAuthorization(ctx, q, sc, eid, aid)
		return err
	})
	return out, err
}

// UpdateAuthorization replaces an authorization last read at version. Its
// documents stay.
func (s *Service) UpdateAuthorization(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, aid id.ID,
	version uint32, in AuthorizationInput,
) (Authorization, error) {
	v, err := s.normalizeAuthorization(in)
	if err != nil {
		return Authorization{}, err
	}
	var out Authorization
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := q.LockTestingAuthorization(ctx, store.LockTestingAuthorizationParams{ID: aid, EngagementID: eid})
		if err := lockRecord(err, before.Version, version, "authorization"); err != nil {
			return err
		}
		changed := changedFields(
			change{"type", string(v.typ) != before.Kind},
			change{"granted_by", v.grantedBy != before.GrantedBy},
			change{"granted_at", !v.grantedAt.Equal(before.GrantedAt)},
			change{"valid_from", !sameTime(v.validFrom, before.ValidFrom)},
			change{"valid_until", !sameTime(v.validUntil, before.ValidUntil)},
			change{"notes", v.notes != before.Notes},
		)
		if changed != "" { // an unchanged save keeps the version
			if err := q.UpdateTestingAuthorization(ctx, store.UpdateTestingAuthorizationParams{
				Kind: string(v.typ), GrantedBy: v.grantedBy, GrantedAt: v.grantedAt,
				ValidFrom: nullTime(v.validFrom), ValidUntil: nullTime(v.validUntil), Notes: v.notes,
				ID: aid, EngagementID: eid,
			}); err != nil {
				return fmt.Errorf("updating authorization: %w", err)
			}
			d := authorizationDetails(aid, v)
			d["changed"] = changed
			record(a.Event(audit.ActionAuthorizationUpdate, audit.OutcomeSuccess, eid, d))
		}
		out, err = getAuthorization(ctx, q, sc, eid, aid)
		return err
	})
	return out, err
}

// DeleteAuthorization deletes an authorization last read at version with
// its documents. Their blobs are removed after the commit.
func (s *Service) DeleteAuthorization(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, aid id.ID,
	version uint32,
) error {
	var docs []id.ID
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := q.LockTestingAuthorization(ctx, store.LockTestingAuthorizationParams{ID: aid, EngagementID: eid})
		if err := lockRecord(err, before.Version, version, "authorization"); err != nil {
			return err
		}
		docs, err = q.ListAuthorizationAttachmentIDs(ctx, store.ListAuthorizationAttachmentIDsParams{
			EngagementID: eid, AuthorizationID: id.Optional(aid),
		})
		if err != nil {
			return fmt.Errorf("listing authorization documents: %w", err)
		}
		// The documents' metadata goes with the authorization (ON DELETE
		// CASCADE); without their wrapped keys the blobs are unreadable.
		if err := q.DeleteTestingAuthorization(ctx, store.DeleteTestingAuthorizationParams{ID: aid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting authorization: %w", err)
		}
		record(a.Event(audit.ActionAuthorizationDelete, audit.OutcomeSuccess, eid, map[string]string{
			"authorization_id": aid.String(), "type": before.Kind, "documents_deleted": strconv.Itoa(len(docs)),
		}))
		return nil
	})
	if err != nil {
		return err
	}
	if s.blobs != nil && len(docs) > 0 {
		s.blobs.RemoveBlobs(ctx, docs, "authorization deleted")
	}
	return nil
}
