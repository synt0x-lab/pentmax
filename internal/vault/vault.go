// Package vault implements the credential vault: test
// credentials of an engagement, given by the client in the portal or
// recorded by the team, sealed under a data key of their own.
//
// Invariants enforced here, not in the callers:
//
//   - A secret leaves the package only through Reveal, as a config.Secret,
//     whose every textual form is "[REDACTED]". Lists, reads and errors carry
//     descriptions only. The client never reads a secret back: the portal
//     side of the vault is write-only.
//
//   - Secrets are sealed with AES-256-GCM under a fresh data key per value,
//     wrapped by the vault key ring. Both are bound to the entry and its
//     engagement, so a sealed value cannot be opened in another row.
//
//   - Entries are added and changed while the engagement is in scoping,
//     ready, testing or retest. Closing or cancelling the engagement shreds
//     every secret (lifecycle), and so does an entry's expiry (maintenance):
//     the sealed value and its wrapped key are deleted, the description
//     stays.
//
//   - Every change and every reveal is audited in its transaction,
//     with IDs and codes only.
//
// Authorization: the route policies decide who may call which function
// (internal users through the internal scope, re-authenticated for a
// reveal; portal users through the portal scope).
package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits.
const (
	MaxEntries     = 100
	MaxSecretBytes = 16384
	MaxLabel       = 200
	MaxUsername    = 320
	MaxTarget      = 2048
	MaxNotes       = 2000
	// MaxLifetime bounds an entry's expiry from now.
	MaxLifetime = 180 * 24 * time.Hour
)

// Kinds of secrets.
var Kinds = []string{"password", "api_key", "ssh_key", "certificate", "other"}

// How an entry was created.
const (
	ViaPortal   = string(store.VaultEntriesCreatedViaPortal)
	ViaInternal = string(store.VaultEntriesCreatedViaInternal)
)

// Why a secret was shredded.
const (
	ShredEngagementClosed = string(store.VaultEntriesShredReasonEngagementClosed)
	ShredExpired          = string(store.VaultEntriesShredReasonExpired)
)

// Reasons of an InputError.
const (
	ReasonRequired = "required"
	ReasonInvalid  = "invalid"
	ReasonTooLong  = "too_long"
	ReasonPast     = "in_the_past"
	ReasonTooLate  = "too_late"
)

var (
	// ErrNotFound means there is no such engagement or entry within the
	// caller's scope.
	ErrNotFound = errors.New("not found")
	// ErrVersionMismatch means the entry changed since the caller read it.
	ErrVersionMismatch = errors.New("changed in the meantime")
	// ErrTooManyEntries means the engagement has MaxEntries.
	ErrTooManyEntries = errors.New("too many vault entries")
	// ErrEngagementState means entries cannot be added or changed in the
	// engagement's state.
	ErrEngagementState = errors.New("the vault of this engagement is closed")
	// ErrShredded means the secret was shredded: there is nothing to reveal.
	ErrShredded = errors.New("the secret was shredded")
	// ErrTeamEntry means a portal user tried to change an entry the team
	// recorded.
	ErrTeamEntry = errors.New("the entry was recorded by the testing team")
)

// InputError reports an invalid field of a request.
type InputError struct{ Field, Reason string }

func (e *InputError) Error() string { return e.Field + ": " + e.Reason }

// Writable reports whether entries may be added and changed while the
// engagement is in state st.
func Writable(st lifecycle.State) bool {
	switch st {
	case lifecycle.Scoping, lifecycle.Ready, lifecycle.Testing, lifecycle.Retest:
		return true
	default:
		return false
	}
}

// Input is a new or changed entry. Secret nil keeps the stored secret (a
// change); a new entry needs one.
type Input struct {
	Label     string
	Kind      string
	Username  string
	Target    string
	Notes     string
	ExpiresAt *time.Time
	Secret    *config.Secret
}

// Ref names a user.
type Ref struct {
	ID   id.ID
	Name string
}

// Entry describes an entry. It never holds the secret.
type Entry struct {
	ID          id.ID
	Label       string
	Kind        string
	Username    string
	Target      string
	Notes       string
	ExpiresAt   *time.Time
	SecretSetAt *time.Time
	ShreddedAt  *time.Time
	ShredReason string
	CreatedVia  string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Version     uint32
	// Internal reads only.
	CreatedBy      Ref
	UpdatedBy      Ref
	LastRevealedBy *Ref
	LastRevealedAt *time.Time
	// Portal reads only: the client may change the entry now.
	Editable bool
}

// Options configure a Service.
type Options struct {
	DB    *sql.DB
	Audit *audit.Log
	Keys  *Keyring
	// Mail tells the team when the client gives or replaces a credential;
	// nil: no notification.
	Mail *mail.Service
	Now  func() time.Time
}

// Service manages the vault.
type Service struct {
	q     *store.Queries
	audit *audit.Log
	keys  *Keyring
	mail  *mail.Service
	now   func() time.Time
}

// New returns a Service.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, keys: o.Keys, mail: o.Mail, now: o.Now}
}

// clean validates an input. A new entry (create) needs a secret.
func (s *Service) clean(in Input, create bool) (Input, error) {
	label, ok := validate.Line(in.Label, 1, MaxLabel)
	if !ok {
		return in, &InputError{Field: "label", Reason: lineReason(in.Label, MaxLabel)}
	}
	in.Label = label
	if !slices.Contains(Kinds, in.Kind) {
		return in, &InputError{Field: "kind", Reason: ReasonInvalid}
	}
	if in.Username, ok = validate.Line(in.Username, 0, MaxUsername); !ok {
		return in, &InputError{Field: "username", Reason: ReasonInvalid}
	}
	if in.Target, ok = validate.Line(in.Target, 0, MaxTarget); !ok {
		return in, &InputError{Field: "target", Reason: ReasonInvalid}
	}
	if in.Notes, ok = validate.Text(in.Notes, MaxNotes); !ok {
		return in, &InputError{Field: "notes", Reason: ReasonInvalid}
	}
	if in.ExpiresAt != nil {
		now := s.now()
		switch {
		case !in.ExpiresAt.After(now):
			return in, &InputError{Field: "expires_at", Reason: ReasonPast}
		case in.ExpiresAt.After(now.Add(MaxLifetime)):
			return in, &InputError{Field: "expires_at", Reason: ReasonTooLate}
		}
		t := in.ExpiresAt.UTC()
		in.ExpiresAt = &t
	}
	if in.Secret == nil {
		if create {
			return in, &InputError{Field: "secret", Reason: ReasonRequired}
		}
		return in, nil
	}
	v := in.Secret.Reveal()
	switch {
	case v == "":
		return in, &InputError{Field: "secret", Reason: ReasonRequired}
	case len(v) > MaxSecretBytes:
		return in, &InputError{Field: "secret", Reason: ReasonTooLong}
	case !utf8.ValidString(v) || strings.ContainsRune(v, 0):
		// Text only: passwords, keys and certificates in PEM form.
		return in, &InputError{Field: "secret", Reason: ReasonInvalid}
	}
	return in, nil
}

func lineReason(s string, maxLen int) string {
	if strings.TrimSpace(s) == "" {
		return ReasonRequired
	}
	if utf8.RuneCountInString(s) > maxLen {
		return ReasonTooLong
	}
	return ReasonInvalid
}

// List returns the entries of an engagement within the scope.
func (s *Service) List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Entry, error) {
	if _, err := s.q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID}); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := s.q.ListVaultEntries(ctx, store.ListVaultEntriesParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxEntries,
	})
	if err != nil {
		return nil, fmt.Errorf("listing vault entries: %w", err)
	}
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, internalEntry(store.GetVaultEntryRow(r)))
	}
	return out, nil
}

// Get returns an entry within the scope.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, eid, vid id.ID) (Entry, error) {
	return get(ctx, s.q, sc, eid, vid)
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, vid id.ID) (Entry, error) {
	r, err := q.GetVaultEntry(ctx, store.GetVaultEntryParams{ID: vid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, ErrNotFound
	}
	if err != nil {
		return Entry{}, fmt.Errorf("reading vault entry: %w", err)
	}
	return internalEntry(r), nil
}

func internalEntry(r store.GetVaultEntryRow) Entry {
	e := Entry{
		ID: r.ID, Label: r.Label, Kind: string(r.Kind), Username: r.Username, Target: r.Target, Notes: r.Notes,
		ExpiresAt: optTime(r.ExpiresAt), SecretSetAt: optTime(r.SecretSetAt), ShreddedAt: optTime(r.ShreddedAt),
		ShredReason: string(r.ShredReason.VaultEntriesShredReason), CreatedVia: string(r.CreatedVia),
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, Version: r.Version,
		CreatedBy: Ref{ID: r.CreatedBy, Name: r.CreatedByName}, UpdatedBy: Ref{ID: r.UpdatedBy, Name: r.UpdatedByName},
		LastRevealedAt: optTime(r.LastRevealedAt),
	}
	if r.LastRevealedBy.Valid {
		e.LastRevealedBy = &Ref{ID: r.LastRevealedBy.ID, Name: r.LastRevealedByName.String}
	}
	return e
}

// lockEngagement locks an engagement within the scope and returns its
// state; tombstones are not found.
func lockEngagement(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (lifecycle.State, error) {
	r, err := q.LockEngagementForChange(ctx, store.LockEngagementForChangeParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("locking engagement: %w", err)
	}
	st := lifecycle.State(r.State)
	if st == lifecycle.Purged {
		return "", ErrNotFound
	}
	return st, nil
}

func lockEntry(ctx context.Context, q *store.Queries, eid, vid id.ID, version uint32) error {
	r, err := q.LockVaultEntry(ctx, store.LockVaultEntryParams{ID: vid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("locking vault entry: %w", err)
	}
	if r.Version != version {
		return ErrVersionMismatch
	}
	return nil
}

// Create adds an entry recorded by the team.
func (s *Service) Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in Input) (Entry, error) {
	in, err := s.clean(in, true)
	if err != nil {
		return Entry{}, err
	}
	var out Entry
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := lockEngagement(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		vid, err := s.create(ctx, q, record, a, eid, st, in, ViaInternal)
		if err != nil {
			return err
		}
		out, err = get(ctx, q, sc, eid, vid)
		return err
	})
	return out, err
}

// create inserts an entry into a locked engagement.
func (s *Service) create(ctx context.Context, q *store.Queries, record func(audit.Event), a audit.Actor, eid id.ID, st lifecycle.State, in Input, via string) (id.ID, error) {
	if !Writable(st) {
		return id.ID{}, ErrEngagementState
	}
	n, err := q.CountVaultEntries(ctx, eid)
	if err != nil {
		return id.ID{}, fmt.Errorf("counting vault entries: %w", err)
	}
	if n >= MaxEntries {
		return id.ID{}, ErrTooManyEntries
	}
	vid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	sealed, err := s.keys.seal(vid, eid, []byte(in.Secret.Reveal()))
	if err != nil {
		return id.ID{}, fmt.Errorf("sealing secret: %w", err)
	}
	now := s.now().UTC()
	if err := q.CreateVaultEntry(ctx, store.CreateVaultEntryParams{
		ID: vid, EngagementID: eid, Label: in.Label, Kind: store.VaultEntriesKind(in.Kind), Username: in.Username,
		Target: in.Target, Notes: in.Notes, ExpiresAt: nullTime(in.ExpiresAt),
		SecretSealed: bytesValue(sealed.Secret), WrappedKey: bytesValue(sealed.WrappedKey),
		KeyID: sql.NullString{String: sealed.KeyID, Valid: true}, SecretSetAt: sql.NullTime{Time: now, Valid: true},
		CreatedVia: store.VaultEntriesCreatedVia(via), CreatedBy: a.UserID, CreatedAt: now, UpdatedBy: a.UserID, UpdatedAt: now,
	}); err != nil {
		return id.ID{}, fmt.Errorf("creating vault entry: %w", err)
	}
	record(a.Event(audit.ActionVaultCreate, audit.OutcomeSuccess, eid, map[string]string{
		"entry_id": vid.String(), "kind": in.Kind, "via": via, "expires": fmt.Sprint(in.ExpiresAt != nil),
	}))
	return vid, nil
}

// Update changes an entry last read at version; a secret in the input
// replaces the stored one (and brings a shredded entry back).
func (s *Service) Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, vid id.ID, version uint32, in Input) (Entry, error) {
	in, err := s.clean(in, false)
	if err != nil {
		return Entry{}, err
	}
	var out Entry
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := lockEngagement(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		if err := lockEntry(ctx, q, eid, vid, version); err != nil {
			return err
		}
		if err := s.update(ctx, q, record, a, eid, vid, st, in); err != nil {
			return err
		}
		out, err = get(ctx, q, sc, eid, vid)
		return err
	})
	return out, err
}

// update changes a locked entry.
func (s *Service) update(ctx context.Context, q *store.Queries, record func(audit.Event), a audit.Actor, eid, vid id.ID, st lifecycle.State, in Input) error {
	if !Writable(st) {
		return ErrEngagementState
	}
	now := s.now().UTC()
	if err := q.UpdateVaultEntry(ctx, store.UpdateVaultEntryParams{
		Label: in.Label, Kind: store.VaultEntriesKind(in.Kind), Username: in.Username, Target: in.Target, Notes: in.Notes,
		ExpiresAt: nullTime(in.ExpiresAt), UpdatedBy: a.UserID, UpdatedAt: now, ID: vid, EngagementID: eid,
	}); err != nil {
		return fmt.Errorf("updating vault entry: %w", err)
	}
	if in.Secret != nil {
		sealed, err := s.keys.seal(vid, eid, []byte(in.Secret.Reveal()))
		if err != nil {
			return fmt.Errorf("sealing secret: %w", err)
		}
		if err := q.SetVaultSecret(ctx, store.SetVaultSecretParams{
			SecretSealed: bytesValue(sealed.Secret), WrappedKey: bytesValue(sealed.WrappedKey),
			KeyID: sql.NullString{String: sealed.KeyID, Valid: true}, SecretSetAt: sql.NullTime{Time: now, Valid: true},
			ID: vid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("storing secret: %w", err)
		}
	}
	record(a.Event(audit.ActionVaultUpdate, audit.OutcomeSuccess, eid, map[string]string{
		"entry_id": vid.String(), "kind": in.Kind, "secret_replaced": fmt.Sprint(in.Secret != nil),
	}))
	return nil
}

// Delete removes an entry last read at version, until the engagement is
// closed or cancelled (lifecycle.ErrFrozen): from then on the entry, its
// secret shredded, is part of the engagement's record until the purge.
func (s *Service) Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, vid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := lockEngagement(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		if lifecycle.Frozen(st) {
			return lifecycle.ErrFrozen
		}
		if err := lockEntry(ctx, q, eid, vid, version); err != nil {
			return err
		}
		return deleteEntry(ctx, q, record, a, eid, vid)
	})
}

func deleteEntry(ctx context.Context, q *store.Queries, record func(audit.Event), a audit.Actor, eid, vid id.ID) error {
	if err := q.DeleteVaultEntry(ctx, store.DeleteVaultEntryParams{ID: vid, EngagementID: eid}); err != nil {
		return fmt.Errorf("deleting vault entry: %w", err)
	}
	record(a.Event(audit.ActionVaultDelete, audit.OutcomeSuccess, eid, map[string]string{"entry_id": vid.String()}))
	return nil
}

// Reveal opens the secret of an entry. Re-authentication is the caller's
// (route) concern; the reveal is audited in its transaction, so a secret is
// never returned without its audit event.
func (s *Service) Reveal(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, vid id.ID) (config.Secret, error) {
	var out config.Secret
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		r, err := q.LockVaultEntry(ctx, store.LockVaultEntryParams{ID: vid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking vault entry: %w", err)
		}
		if r.ShreddedAt.Valid {
			return ErrShredded
		}
		sv, err := q.ReadVaultSecret(ctx, store.ReadVaultSecretParams{ID: vid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("reading sealed secret: %w", err)
		}
		plain, err := s.keys.open(vid, eid, sealed{
			Secret: []byte(sv.SecretSealed.String), WrappedKey: []byte(sv.WrappedKey.String), KeyID: sv.KeyID.String,
		})
		if err != nil {
			return fmt.Errorf("opening secret of vault entry %s: %w", vid, err)
		}
		out = config.NewSecret(string(plain))
		clear(plain)
		if err := q.MarkVaultRevealed(ctx, store.MarkVaultRevealedParams{
			LastRevealedBy: id.NullID{ID: a.UserID, Valid: true}, LastRevealedAt: sql.NullTime{Time: s.now().UTC(), Valid: true},
			ID: vid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("recording reveal: %w", err)
		}
		record(a.Event(audit.ActionVaultReveal, audit.OutcomeSuccess, eid, map[string]string{"entry_id": vid.String()}))
		return nil
	})
	if err != nil {
		return config.Secret{}, err
	}
	return out, nil
}

// PortalList returns the entries of an engagement of the portal user's
// client, without who recorded or revealed them.
func (s *Service) PortalList(ctx context.Context, sc policy.PortalScope, eid id.ID) ([]Entry, error) {
	cid := id.NullID{ID: sc.ClientID(), Valid: true}
	eng, err := s.q.PortalGetEngagement(ctx, store.PortalGetEngagementParams{ID: eid, PortalClientID: cid})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	rows, err := s.q.PortalListVaultEntries(ctx, store.PortalListVaultEntriesParams{EngagementID: eid, PortalClientID: cid, Limit: MaxEntries})
	if err != nil {
		return nil, fmt.Errorf("listing vault entries: %w", err)
	}
	writable := Writable(lifecycle.State(eng.State))
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, Entry{
			ID: r.ID, Label: r.Label, Kind: string(r.Kind), Username: r.Username, Target: r.Target, Notes: r.Notes,
			ExpiresAt: optTime(r.ExpiresAt), SecretSetAt: optTime(r.SecretSetAt), ShreddedAt: optTime(r.ShreddedAt),
			ShredReason: string(r.ShredReason.VaultEntriesShredReason), CreatedVia: string(r.CreatedVia),
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, Version: r.Version,
			Editable: writable && r.CreatedVia == store.VaultEntriesCreatedViaPortal,
		})
	}
	return out, nil
}

// portalEntry returns one entry as PortalList shows it.
func (s *Service) portalEntry(ctx context.Context, sc policy.PortalScope, eid, vid id.ID) (Entry, error) {
	list, err := s.PortalList(ctx, sc, eid)
	if err != nil {
		return Entry{}, err
	}
	for _, e := range list {
		if e.ID == vid {
			return e, nil
		}
	}
	return Entry{}, ErrNotFound
}

// PortalCreate adds an entry given by the client.
func (s *Service) PortalCreate(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid id.ID, in Input) (Entry, error) {
	in, err := s.clean(in, true)
	if err != nil {
		return Entry{}, err
	}
	var vid id.ID
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		r, err := q.PortalLockEngagement(ctx, store.PortalLockEngagementParams{ID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true}})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("locking engagement: %w", err)
		}
		if vid, err = s.create(ctx, q, record, a, eid, lifecycle.State(r.State), in, ViaPortal); err != nil {
			return err
		}
		// Links and IDs only, never the label or the secret.
		return s.mail.NotifyVaultCredential(ctx, q, eid)
	})
	if err != nil {
		return Entry{}, err
	}
	return s.portalEntry(ctx, sc, eid, vid)
}

// portalLock locks an entry the client recorded, through the portal scope.
func portalLock(ctx context.Context, q *store.Queries, sc policy.PortalScope, eid, vid id.ID, version uint32) (lifecycle.State, error) {
	r, err := q.PortalLockVaultEntry(ctx, store.PortalLockVaultEntryParams{
		ID: vid, EngagementID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true},
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("locking vault entry: %w", err)
	}
	if r.Version != version {
		return "", ErrVersionMismatch
	}
	if r.CreatedVia != store.VaultEntriesCreatedViaPortal {
		return "", ErrTeamEntry
	}
	return lifecycle.State(r.EngagementState), nil
}

// PortalUpdate changes an entry the client recorded.
func (s *Service) PortalUpdate(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, vid id.ID, version uint32, in Input) (Entry, error) {
	in, err := s.clean(in, false)
	if err != nil {
		return Entry{}, err
	}
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		st, err := portalLock(ctx, q, sc, eid, vid, version)
		if err != nil {
			return err
		}
		if err := s.update(ctx, q, record, a, eid, vid, st, in); err != nil {
			return err
		}
		if in.Secret == nil {
			return nil // the credential itself stayed
		}
		return s.mail.NotifyVaultCredential(ctx, q, eid)
	})
	if err != nil {
		return Entry{}, err
	}
	return s.portalEntry(ctx, sc, eid, vid)
}

// PortalDelete removes an entry the client recorded.
func (s *Service) PortalDelete(ctx context.Context, sc policy.PortalScope, a audit.Actor, eid, vid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := portalLock(ctx, q, sc, eid, vid, version); err != nil {
			return err
		}
		return deleteEntry(ctx, q, record, a, eid, vid)
	})
}

// expiryBatch bounds the entries shredded per maintenance run.
const expiryBatch = 100

// ShredExpired shreds the secrets of expired entries, each in its own
// transaction with its audit event. It returns how many were shredded.
func (s *Service) ShredExpired(ctx context.Context) (int, error) {
	now := s.now().UTC()
	rows, err := s.q.ListExpiredVaultEntries(ctx, store.ListExpiredVaultEntriesParams{
		ExpiresAt: sql.NullTime{Time: now, Valid: true}, Limit: expiryBatch,
	})
	if err != nil {
		return 0, fmt.Errorf("listing expired vault entries: %w", err)
	}
	n := 0
	for _, r := range rows {
		err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
			changed, err := q.ShredExpiredVaultEntry(ctx, store.ShredExpiredVaultEntryParams{
				At: sql.NullTime{Time: now, Valid: true}, ID: r.ID,
			})
			if err != nil {
				return fmt.Errorf("shredding vault entry: %w", err)
			}
			if changed == 0 {
				return nil // changed in the meantime (a new secret, or deleted)
			}
			n++
			record(audit.Event{
				Action: audit.ActionVaultShred, Outcome: audit.OutcomeSuccess, Source: audit.SourceJob, TargetID: r.EngagementID,
				Details: map[string]string{"entry_id": r.ID.String(), "reason": ShredExpired},
			})
			return nil
		})
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// RunExpiry shreds expired secrets every interval until ctx ends.
func (s *Service) RunExpiry(ctx context.Context, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := s.ShredExpired(ctx); err != nil && ctx.Err() == nil {
				log.WarnContext(ctx, "vault expiry failed", slog.String("error", err.Error()))
			} else if n > 0 {
				log.InfoContext(ctx, "expired vault secrets shredded", slog.Int("count", n))
			}
		}
	}
}

func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}

func optTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *t, Valid: true}
}

// bytesValue stores binary data in a column sqlc maps to a string.
func bytesValue(b []byte) sql.NullString {
	return sql.NullString{String: string(b), Valid: true}
}
