package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Status is the status of a finding.
type Status string

// The statuses. A finding in review or final is locked: its content, assets
// and evidence change only after it went back to draft.
const (
	StatusDraft    Status = "draft"
	StatusInReview Status = "in_review"
	StatusFinal    Status = "final"
)

// Action changes the status of a finding.
type Action string

// The actions. Which ones apply depends on the status and on review.required:
//
//	review off: draft ─finalize→ final ─reopen→ draft
//	review on:  draft ─submit→ in_review ─approve→ final ─reopen→ draft
//	                           in_review ─return→ draft
//
// A finding left in review when review was turned off can be finalized or
// returned. Approving requires a user who never changed the content.
const (
	ActionSubmit   Action = "submit"
	ActionApprove  Action = "approve"
	ActionFinalize Action = "finalize"
	ActionReturn   Action = "return"
	ActionReopen   Action = "reopen"
)

// Actions lists the actions.
var Actions = []Action{ActionSubmit, ActionApprove, ActionFinalize, ActionReturn, ActionReopen}

// WarnTranslationNeeded is raised when a finding whose text still needs a
// translation is finalized or approved.
const WarnTranslationNeeded = "finding.translation_needed"

// Limits of comments, in characters where they are lengths.
const (
	MaxComment  = 10000
	MaxComments = 500
	// MaxEngagementComments bounds the comments of all findings of one
	// engagement (threat model review): without it, 500 comments
	// on each of MaxFindings findings could grow the database by tens of
	// gigabytes outside the storage quota.
	MaxEngagementComments = 10000
)

var (
	// ErrInvalidStatusChange means the action does not apply to the
	// finding's status, or not while review is (or is not) required.
	ErrInvalidStatusChange = errors.New("the action does not apply to the finding's status")
	// ErrApproverIsEditor means the approving user changed the finding's
	// content: review needs a second pair of eyes.
	ErrApproverIsEditor = errors.New("an editor of the finding cannot approve it")
	// ErrCommentNotFound means the finding has no such comment.
	ErrCommentNotFound = errors.New("comment not found")
	// ErrNotCommentAuthor means a user other than the author (and not an
	// admin) tried to delete a comment.
	ErrNotCommentAuthor = errors.New("only the author or an admin deletes a comment")
	// ErrTooManyComments means the finding has MaxComments comments.
	ErrTooManyComments = errors.New("the finding has too many comments")
	// ErrTooManyEngagementComments means the engagement has
	// MaxEngagementComments comments.
	ErrTooManyEngagementComments = errors.New("the engagement has too many comments")
)

// StatusInput is a status change of a finding.
type StatusInput struct {
	Action string
	// Acknowledge must list exactly the warnings a finalization or approval
	// raises.
	Acknowledge []string
	// Reason is required when warnings are acknowledged and when a final
	// finding is reopened. When a finding is returned from review, a reason
	// is added to it as a comment.
	Reason string
}

// AddEditor records that user changed the content of a finding. The
// engagement must be locked in q's transaction. The evidence service calls
// it too.
func AddEditor(ctx context.Context, q *store.Queries, eid, fid, user id.ID) error {
	if err := q.AddFindingEditor(ctx, store.AddFindingEditorParams{FindingID: fid, UserID: user, EngagementID: eid}); err != nil {
		return fmt.Errorf("recording editor: %w", err)
	}
	return nil
}

func stampOf(by id.NullID, name sql.NullString, at sql.NullTime) *Stamp {
	if !by.Valid || !at.Valid {
		return nil
	}
	return &Stamp{By: Ref{ID: by.ID, Name: name.String}, At: at.Time}
}

// statusChange is what an action does to a finding (plan).
type statusChange struct {
	to                  Status
	submitted, finalize bool // set the stamp (else cleared, or kept: keepSubmitted)
	keepSubmitted       bool
	approved            bool
	checks              bool // finalization: raise the warnings
}

// plan returns the change of action from status from with review set or
// not, or ErrInvalidStatusChange.
func plan(action Action, from Status, review bool) (statusChange, error) {
	switch {
	case action == ActionSubmit && review && from == StatusDraft:
		return statusChange{to: StatusInReview, submitted: true}, nil
	case action == ActionApprove && review && from == StatusInReview:
		return statusChange{to: StatusFinal, finalize: true, keepSubmitted: true, approved: true, checks: true}, nil
	case action == ActionFinalize && !review && (from == StatusDraft || from == StatusInReview):
		return statusChange{to: StatusFinal, finalize: true, keepSubmitted: from == StatusInReview, checks: true}, nil
	case action == ActionReturn && from == StatusInReview:
		return statusChange{to: StatusDraft}, nil
	case action == ActionReopen && from == StatusFinal:
		return statusChange{to: StatusDraft}, nil
	}
	return statusChange{}, ErrInvalidStatusChange
}

// ChangeStatus applies a status action to a finding last read at version.
// Finalizing and approving check the finding again: assets that
// the current scope does not cover and whose warning was not acknowledged,
// and an outstanding translation, raise warnings that must be acknowledged
// exactly and with a reason, recorded on the timeline. Reopening a final
// finding requires a reason, recorded on the timeline as well.
func (s *Service) ChangeStatus(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, version uint32,
	in StatusInput,
) (Finding, error) {
	action := Action(in.Action)
	if !slices.Contains(Actions, action) {
		return Finding{}, fieldErr("action", ReasonInvalid)
	}
	reason, ok := validate.Text(in.Reason, lifecycle.MaxReason)
	if !ok {
		return Finding{}, fieldErr("reason", ReasonInvalid)
	}
	var comment *markdown.Node
	if action == ActionReturn && reason != "" {
		// The reason becomes a comment: parse it before the transaction.
		doc, err := markdown.ParseFor(ctx, sc.UserID.String(), reason)
		if err != nil {
			return Finding{}, err
		}
		comment = &doc
	}
	var out Finding
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := lockFinding(ctx, q, eid, fid, version)
		if err != nil {
			return err
		}
		review, err := q.ShareReviewRequired(ctx)
		if err != nil {
			return fmt.Errorf("reading review.required: %w", err)
		}
		from := Status(before.Status)
		ch, err := plan(action, from, review)
		if err != nil {
			return err
		}
		if action == ActionApprove {
			n, err := q.IsFindingEditor(ctx, store.IsFindingEditorParams{FindingID: fid, EngagementID: eid, UserID: a.UserID})
			if err != nil {
				return fmt.Errorf("reading editors: %w", err)
			}
			if n > 0 {
				return ErrApproverIsEditor
			}
		}
		var raised, codes []string
		var acks []store.ListFindingAssetsRow
		if ch.checks {
			if raised, codes, acks, err = finalChecks(ctx, q, sc, eid, fid, before.TranslationNeeded); err != nil {
				return err
			}
		}
		if !lifecycle.Acknowledges(in.Acknowledge, raised) {
			if raised == nil {
				raised = []string{}
			}
			return &WarningsError{Warnings: raised}
		}
		if (len(raised) > 0 || action == ActionReopen) && reason == "" {
			return fieldErr("reason", ReasonRequired)
		}
		for _, as := range acks {
			if err := q.SetFindingAssetAcknowledged(ctx, store.SetFindingAssetAcknowledgedParams{
				Acknowledged: as.Acknowledged, FindingID: fid, EngagementID: eid, TargetKey: as.TargetKey,
			}); err != nil {
				return fmt.Errorf("acknowledging asset: %w", err)
			}
		}
		now := s.now().UTC()
		p := store.SetFindingStatusParams{Status: string(ch.to), Approved: ch.approved, ID: fid, EngagementID: eid}
		switch {
		case ch.submitted:
			p.SubmittedBy, p.SubmittedAt = id.NullID{ID: a.UserID, Valid: true}, sql.NullTime{Time: now, Valid: true}
		case ch.keepSubmitted:
			p.SubmittedBy, p.SubmittedAt = before.SubmittedBy, before.SubmittedAt
		}
		if ch.finalize {
			p.FinalizedBy, p.FinalizedAt = id.NullID{ID: a.UserID, Valid: true}, sql.NullTime{Time: now, Valid: true}
		}
		if err := q.SetFindingStatus(ctx, p); err != nil {
			return fmt.Errorf("changing status: %w", err)
		}
		kind := lifecycle.KindFindingFinal
		if action == ActionReopen {
			kind = lifecycle.KindFindingReopen
		}
		details := map[string]string{}
		if action != ActionReturn {
			if details, err = s.recordAcknowledgement(ctx, q, a, eid, fid, kind, codes, reason); err != nil {
				return err
			}
		}
		if comment != nil {
			cid, err := s.insertComment(ctx, q, a, eid, fid, reason, *comment, now)
			if err != nil {
				return err
			}
			details["comment_id"] = cid.String()
		}
		details["finding_id"], details["action"] = fid.String(), string(action)
		details["from"], details["to"], details["approved"] = string(from), string(ch.to), strconv.FormatBool(ch.approved)
		record(a.Event(audit.ActionFindingStatus, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, fid)
		return err
	})
	if errors.Is(err, ErrApproverIsEditor) {
		// A refused approval is worth knowing about: someone tried to
		// approve their own work.
		s.audit.Record(ctx, a.Event(audit.ActionFindingStatus, audit.OutcomeDenied, eid, map[string]string{
			"finding_id": fid.String(), "action": string(action), "reason": "approver_is_editor",
		}))
	}
	return out, err
}

// finalChecks returns the warnings a finalization raises, sorted: affected
// assets the current scope does not cover whose current warning was not
// acknowledged (with their position, like a save), and an outstanding
// translation. codes are the same without positions, deduplicated, for the
// timeline. acks are the assets with the code to store once acknowledged.
func finalChecks(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, fid id.ID, translationNeeded bool,
) (raised, codes []string, acks []store.ListFindingAssetsRow, err error) {
	stored, err := q.ListFindingAssets(ctx, store.ListFindingAssetsParams{FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("listing assets: %w", err)
	}
	items, err := scopeEntries(ctx, q, sc, eid)
	if err != nil {
		return nil, nil, nil, err
	}
	for i, as := range stored {
		t, err := scope.Parse(scope.Type(as.Kind), as.Target, as.Ports)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("stored asset does not parse: %w", err)
		}
		cov := scope.Coverage(t, items)
		if cov == scope.CoverageIn {
			continue
		}
		code := warningCode(cov)
		if slices.Contains(splitCodes(as.Acknowledged), code) {
			continue
		}
		raised = append(raised, code+"@"+strconv.Itoa(i))
		codes = append(codes, code)
		as.Acknowledged = code
		acks = append(acks, as)
	}
	if translationNeeded {
		raised = append(raised, WarnTranslationNeeded)
		codes = append(codes, WarnTranslationNeeded)
	}
	slices.Sort(raised)
	slices.Sort(codes)
	return raised, slices.Compact(codes), acks, nil
}

// Comment is a comment on a finding.
type Comment struct {
	ID        id.ID
	Body      string
	Doc       markdown.Node
	Author    Ref
	CreatedAt time.Time
}

// ListComments returns the comments of a finding within the scope, oldest
// first.
func (s *Service) ListComments(ctx context.Context, sc policy.InternalScope, eid, fid id.ID) ([]Comment, error) {
	if _, err := s.q.CheckFinding(ctx, store.CheckFindingParams{ID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID}); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("reading finding: %w", err)
	}
	rows, err := s.q.ListFindingComments(ctx, store.ListFindingCommentsParams{
		FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxComments,
	})
	if err != nil {
		return nil, fmt.Errorf("listing comments: %w", err)
	}
	out := make([]Comment, 0, len(rows))
	for _, r := range rows {
		c := Comment{ID: r.ID, Body: r.Body, Author: Ref{ID: r.AuthorID, Name: r.AuthorName}, CreatedAt: r.CreatedAt}
		// Trees of an older format are made again; nothing is written on a read.
		if r.DocVersion != markdown.Version || json.Unmarshal(r.Doc, &c.Doc) != nil {
			if c.Doc, err = markdown.ParseFor(ctx, sc.UserID.String(), r.Body); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// AddComment adds a Markdown comment to a finding within the scope, in any
// status: discussing a finding does not change it.
func (s *Service) AddComment(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, body string) (Comment, error) {
	text, ok := validate.Markdown(body, MaxComment)
	switch {
	case !ok && utf8.ValidString(body) && validate.MarkdownLength(body) > MaxComment:
		return Comment{}, fieldErr("body", ReasonTooLong)
	case !ok:
		return Comment{}, fieldErr("body", ReasonInvalid)
	case strings.TrimSpace(text) == "":
		return Comment{}, fieldErr("body", ReasonRequired)
	}
	doc, err := markdown.ParseFor(ctx, sc.UserID.String(), text)
	if err != nil {
		return Comment{}, err
	}
	var out Comment
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if _, err := q.LockFinding(ctx, store.LockFindingParams{ID: fid, EngagementID: eid}); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("locking finding: %w", err)
		}
		now := s.now().UTC()
		cid, err := s.insertComment(ctx, q, a, eid, fid, text, doc, now)
		if err != nil {
			return err
		}
		record(a.Event(audit.ActionFindingCommentCreate, audit.OutcomeSuccess, eid, map[string]string{
			"finding_id": fid.String(), "comment_id": cid.String(),
		}))
		out = Comment{ID: cid, Body: text, Doc: doc, CreatedAt: now, Author: Ref{ID: a.UserID}}
		return nil
	})
	if err != nil {
		return Comment{}, err
	}
	// The author's display name, as the list shows it.
	list, err := s.ListComments(ctx, sc, eid, fid)
	if err != nil {
		return Comment{}, err
	}
	for _, c := range list {
		if c.ID == out.ID {
			return c, nil
		}
	}
	return out, nil
}

// insertComment stores a comment. The engagement and the finding must be
// locked in q's transaction, so both counts hold until the commit.
func (s *Service) insertComment(ctx context.Context, q *store.Queries, a audit.Actor, eid, fid id.ID, body string,
	doc markdown.Node, at time.Time,
) (id.ID, error) {
	n, err := q.CountFindingComments(ctx, store.CountFindingCommentsParams{FindingID: fid, EngagementID: eid})
	if err != nil {
		return id.ID{}, fmt.Errorf("counting comments: %w", err)
	}
	if n >= MaxComments {
		return id.ID{}, ErrTooManyComments
	}
	total, err := q.CountEngagementComments(ctx, eid)
	if err != nil {
		return id.ID{}, fmt.Errorf("counting comments: %w", err)
	}
	if total >= MaxEngagementComments {
		return id.ID{}, ErrTooManyEngagementComments
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return id.ID{}, err
	}
	cid, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	if err := q.CreateFindingComment(ctx, store.CreateFindingCommentParams{
		ID: cid, EngagementID: eid, FindingID: fid, Body: body, Doc: raw, DocVersion: markdown.Version,
		AuthorID: a.UserID, CreatedAt: at,
	}); err != nil {
		return id.ID{}, fmt.Errorf("creating comment: %w", err)
	}
	return cid, nil
}

// DeleteComment deletes a comment of a finding within the scope. Only its
// author or an admin may (policy.InternalScope.ModeratesComments).
func (s *Service) DeleteComment(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, cid id.ID) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		c, err := q.LockFindingComment(ctx, store.LockFindingCommentParams{ID: cid, FindingID: fid, EngagementID: eid})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrCommentNotFound
		}
		if err != nil {
			return fmt.Errorf("locking comment: %w", err)
		}
		own := c.AuthorID == a.UserID
		if !own && !sc.ModeratesComments() {
			return ErrNotCommentAuthor
		}
		if err := q.DeleteFindingComment(ctx, store.DeleteFindingCommentParams{ID: cid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting comment: %w", err)
		}
		record(a.Event(audit.ActionFindingCommentDelete, audit.OutcomeSuccess, eid, map[string]string{
			"finding_id": fid.String(), "comment_id": cid.String(), "own": strconv.FormatBool(own),
		}))
		return nil
	})
}
