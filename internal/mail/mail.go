// Package mail sends pentmax's outbound e-mail: password
// reset links, portal invitations and notifications.
//
// Invariants enforced here, not in the callers:
//
//   - Every message is plain text to one recipient and carries links and
//     identifiers only: never finding text, a credential, its label, a
//     report or an engagement's name.
//
//   - Links are built from configured origins (mfa.webauthn_origins,
//     portal.url), never from a request's Host header, so nobody can make
//     pentmax mail a link to another site.
//
//   - Messages are jobs, enqueued in the transaction of the
//     change they report, and sent by the worker with retries. A job holds
//     the recipient's account ID, read when the mail is sent; a link with a
//     token and its address are sealed with a key that exists only in this
//     process, so the token never rests in the database or a backup.
//
//   - Delivery requires TLS unless mail.tls is none; there is no fallback to
//     clear text.
package mail

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	netmail "net/mail"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/jobs"
)

// JobKind is the job kind of one message.
const JobKind = "mail.send"

// maxAttempts bounds the attempts of one message: with the default backoff
// (15 s doubled per attempt, at most 15 minutes) about an hour of retries.
const maxAttempts = 9

// Templates.
const (
	TemplatePasswordReset    = "password_reset"
	TemplatePortalInvitation = "portal_invitation"
	TemplateVaultCredential  = "vault_credential" //nolint:gosec // G101: a template name, not a credential.
	TemplateReportPublished  = "report_published"
)

// Job error codes.
const (
	CodeRefused        = "smtp_refused"
	CodeUnavailable    = "smtp_unavailable"
	CodeDisabled       = "mail_disabled"
	CodeNoSTARTTLS     = "smtp_no_starttls"
	CodeTLS            = "smtp_tls"
	CodeSealed         = "sealed_elsewhere"
	CodeInvalidPayload = "invalid_payload"
)

// ErrDisabled means outbound mail is not configured.
var ErrDisabled = errors.New("mail: outbound mail is not configured")

// Service enqueues and sends messages. A nil *Service is valid: mail is off,
// notifications do nothing and links cannot be sent.
type Service struct {
	sender   Sender
	from     *netmail.Address
	seal     *sealer
	internal string
	portal   string
	log      *slog.Logger
	now      func() time.Time
	db       *sql.DB
}

// Options are the dependencies of a Service.
type Options struct {
	DB     *sql.DB
	Sender Sender
	// From is mail.from.
	From string
	// InternalOrigin is the origin of the internal application (the first
	// of mfa.webauthn_origins); PortalOrigin is portal.url or the same.
	InternalOrigin string
	PortalOrigin   string
	Log            *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
}

// New returns a mail service.
func New(o Options) (*Service, error) {
	from, err := config.ParseMailFrom(o.From)
	if err != nil {
		return nil, fmt.Errorf("mail.from %w", err)
	}
	if o.InternalOrigin == "" || o.PortalOrigin == "" {
		return nil, errors.New("mail: the origins for links are required")
	}
	seal, err := newSealer()
	if err != nil {
		return nil, err
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{
		sender: o.Sender, from: from, seal: seal, internal: o.InternalOrigin, portal: o.PortalOrigin,
		log: o.Log, now: o.Now, db: o.DB,
	}, nil
}

// Enabled reports whether mail is configured.
func (s *Service) Enabled() bool { return s != nil }

// Seal protects v for a job payload of another package (the password reset
// request), bound to domain.
func (s *Service) Seal(domain string, v any) (string, error) {
	if s == nil {
		return "", ErrDisabled
	}
	return s.seal.seal(domain, v)
}

// Open opens what Seal sealed for domain; ErrSealedElsewhere when this
// process did not seal it.
func (s *Service) Open(domain, sealed string, v any) error {
	if s == nil {
		return ErrDisabled
	}
	return s.seal.open(domain, sealed, v)
}

// payload is the job payload of one message.
type payload struct {
	Template string `json:"template"`
	// UserID is the recipient's account; its address is read when sending.
	UserID *id.ID `json:"user_id,omitempty"`
	// EngagementID is the engagement a notification links to.
	EngagementID *id.ID `json:"engagement_id,omitempty"`
	// Sealed holds a link with a token and its recipient (sealedLink).
	Sealed string `json:"sealed,omitempty"`
}

// sealedLink is the sealed part of a link message.
type sealedLink struct {
	To      string    `json:"to"`
	Link    string    `json:"link"`
	Expires time.Time `json:"expires"`
}

// sealDomain binds sealed links to mail jobs.
const sealDomain = "pentmax-mail-link-v1"

// Surfaces of reset links.
const (
	SurfaceInternal = "internal"
	SurfacePortal   = "portal"
)

// EnqueuePasswordReset queues the reset link of token for the account at
// address to on surface. Pass the queries of the reset's transaction.
func (s *Service) EnqueuePasswordReset(ctx context.Context, q *store.Queries, surface, to, token string, expires time.Time) error {
	if s == nil {
		return ErrDisabled
	}
	origin, path := s.internal, "/reset-password#"
	if surface == SurfacePortal {
		origin, path = s.portal, "/portal/reset-password#"
	}
	return s.enqueueLink(ctx, q, TemplatePasswordReset, to, origin+path+token, expires)
}

// EnqueueInvitation queues a portal invitation link for the contact at
// address to. Pass the queries of the invitation's transaction.
func (s *Service) EnqueueInvitation(ctx context.Context, q *store.Queries, to, token string, expires time.Time) error {
	if s == nil {
		return ErrDisabled
	}
	return s.enqueueLink(ctx, q, TemplatePortalInvitation, to, s.portal+"/portal/invite#"+token, expires)
}

func (s *Service) enqueueLink(ctx context.Context, q *store.Queries, template, to, link string, expires time.Time) error {
	if s == nil {
		return ErrDisabled
	}
	if err := checkRecipient(to); err != nil {
		return err
	}
	sealed, err := s.seal.seal(sealDomain+template, sealedLink{To: to, Link: link, Expires: expires.UTC()})
	if err != nil {
		return err
	}
	return s.enqueue(ctx, q, payload{Template: template, Sealed: sealed})
}

// NotifyVaultCredential tells the engagement's team that a client user gave
// or replaced a credential: one message per active
// assigned internal user, with a link to the engagement only. Pass the
// queries of the vault change's transaction. Does nothing without mail.
func (s *Service) NotifyVaultCredential(ctx context.Context, q *store.Queries, eid id.ID) error {
	if s == nil {
		return nil
	}
	users, err := q.ListEngagementTeamRecipients(ctx, eid)
	if err != nil {
		return fmt.Errorf("mail: reading the engagement's team: %w", err)
	}
	return s.notify(ctx, q, TemplateVaultCredential, eid, users)
}

// NotifyReportPublished tells the portal users of the engagement's client
// that a report version was published: a link only.
// Pass the queries of the publication's transaction. Does nothing without
// mail.
func (s *Service) NotifyReportPublished(ctx context.Context, q *store.Queries, eid id.ID) error {
	if s == nil {
		return nil
	}
	users, err := q.ListEngagementPortalRecipients(ctx, eid)
	if err != nil {
		return fmt.Errorf("mail: reading the client's portal users: %w", err)
	}
	return s.notify(ctx, q, TemplateReportPublished, eid, users)
}

func (s *Service) notify(ctx context.Context, q *store.Queries, template string, eid id.ID, users []id.ID) error {
	for _, uid := range users {
		if err := s.enqueue(ctx, q, payload{Template: template, UserID: &uid, EngagementID: &eid}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) enqueue(ctx context.Context, q *store.Queries, p payload) error {
	if _, err := jobs.Enqueue(ctx, q, JobKind, p, jobs.EnqueueOptions{MaxAttempts: maxAttempts}); err != nil {
		return fmt.Errorf("mail: queueing a message: %w", err)
	}
	return nil
}

// result is what a finished job stores: whether the message went out.
type result struct {
	Sent    bool   `json:"sent"`
	Skipped string `json:"skipped,omitempty"`
}

// Send is the job handler of JobKind.
func (s *Service) Send(ctx context.Context, j jobs.Claimed) (any, error) {
	if s == nil {
		// Queued while mail was configured; the configuration changed since.
		return nil, jobs.Permanent(jobs.Coded(CodeDisabled, ErrDisabled))
	}
	var p payload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return nil, jobs.Permanent(jobs.Coded(CodeInvalidPayload, err))
	}
	msg, skipped, err := s.render(ctx, p)
	if err != nil {
		return nil, err
	}
	if skipped != "" {
		s.log.InfoContext(ctx, "mail skipped", slog.String("template", p.Template),
			slog.String("job_id", j.ID.String()), slog.String("reason", skipped))
		return result{Skipped: skipped}, nil
	}
	raw, err := build(s.from, msg, s.now())
	if err != nil {
		return nil, jobs.Permanent(jobs.Coded(CodeInvalidPayload, err))
	}
	if err := s.sender.Send(ctx, msg.To, raw); err != nil {
		code := errorCode(err)
		attrs := []any{
			slog.String("template", p.Template), slog.String("job_id", j.ID.String()),
			slog.Int("attempt", j.Attempt), slog.Int("max_attempts", j.MaxAttempts),
			slog.String("code", code), slog.String("error", err.Error()),
		}
		if IsPermanent(err) || j.Attempt >= j.MaxAttempts {
			s.log.ErrorContext(ctx, "mail delivery failed", attrs...)
			return nil, jobs.Permanent(jobs.Coded(code, err))
		}
		s.log.WarnContext(ctx, "mail delivery failed, will retry", attrs...)
		return nil, jobs.Coded(code, err)
	}
	attrs := []any{slog.String("template", p.Template), slog.String("job_id", j.ID.String())}
	if p.UserID != nil {
		attrs = append(attrs, slog.String("user_id", p.UserID.String()))
	}
	s.log.InfoContext(ctx, "mail sent", attrs...)
	return result{Sent: true}, nil
}

// errorCode maps a delivery error to the code stored with the job.
func errorCode(err error) string {
	var t tlsError
	switch {
	case errors.Is(err, ErrNoSTARTTLS):
		return CodeNoSTARTTLS
	case errors.As(err, &t):
		return CodeTLS
	case IsPermanent(err):
		return CodeRefused
	default:
		return CodeUnavailable
	}
}

// render resolves a payload to its message, or to a reason to skip it.
func (s *Service) render(ctx context.Context, p payload) (Message, string, error) {
	switch p.Template {
	case TemplatePasswordReset, TemplatePortalInvitation:
		var l sealedLink
		if err := s.seal.open(sealDomain+p.Template, p.Sealed, &l); err != nil {
			if errors.Is(err, ErrSealedElsewhere) {
				// The server restarted since the link was queued: the token is
				// gone with the key. The user asks again.
				return Message{}, "", jobs.Permanent(jobs.Coded(CodeSealed, err))
			}
			return Message{}, "", jobs.Permanent(jobs.Coded(CodeInvalidPayload, err))
		}
		if !s.now().Before(l.Expires) {
			return Message{}, "link_expired", nil
		}
		return linkMessage(p.Template, l), "", nil
	case TemplateVaultCredential, TemplateReportPublished:
		if p.UserID == nil || p.EngagementID == nil {
			return Message{}, "", jobs.Permanent(jobs.Coded(CodeInvalidPayload, errors.New("missing reference")))
		}
		to, skipped, err := s.recipient(ctx, *p.UserID, p.Template == TemplateReportPublished)
		if err != nil || skipped != "" {
			return Message{}, skipped, err
		}
		return notificationMessage(p.Template, to, s.internal, s.portal, *p.EngagementID), "", nil
	default:
		return Message{}, "", jobs.Permanent(jobs.Coded(CodeInvalidPayload, fmt.Errorf("unknown template %q", p.Template)))
	}
}

// recipient reads the address of a notification's recipient when it is
// sent: a deactivated or removed account, or one that changed sides,
// receives nothing.
func (s *Service) recipient(ctx context.Context, uid id.ID, portal bool) (string, string, error) {
	r, err := store.New(s.db).GetMailRecipient(ctx, uid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "recipient_gone", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("mail: reading the recipient: %w", err)
	}
	switch {
	case r.DeactivatedAt.Valid || r.RemovedAt.Valid:
		return "", "recipient_inactive", nil
	case (r.Role == "client") != portal: // nosemgrep: pentmax.go.permission-check-outside-policy
		// The account's side, not an access decision: a notification for the
		// portal goes to portal accounts only, and the other way round.
		return "", "recipient_inactive", nil
	}
	return r.Email, "", nil
}
