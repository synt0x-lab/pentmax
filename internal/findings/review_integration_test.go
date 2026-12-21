//go:build integration

package findings_test

import (
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/settings"
)

// setReview turns review.required on or off as Ada.
func (e *env) setReview(t *testing.T, on bool) {
	t.Helper()
	svc := settings.New(settings.Options{DB: e.db, Audit: audittest.New(t, e.db, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)})
	cur, err := svc.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Update(t.Context(), e.ada, cur.Version, settings.Input{ReviewRequired: on}); err != nil {
		t.Fatal(err)
	}
}

// status applies action as a, in the scope named by who (pete, paul, all).
func (e *env) status(t *testing.T, who string, a audit.Actor, f findings.Finding, action findings.Action, ack []string, reason string) (findings.Finding, error) {
	t.Helper()
	scope := e.peteSc
	switch who {
	case "all":
		scope = e.all
	case "paul":
		scope = e.paulSc
	}
	return e.svc.ChangeStatus(t.Context(), scope, a, e.own, f.ID, f.Version,
		findings.StatusInput{Action: string(action), Acknowledge: ack, Reason: reason})
}

// TestReviewSeparatesAuthorAndApprover: with review required, the author
// cannot finalize or approve their own finding; an assigned colleague who
// never changed it can. In review and final, the finding is locked;
// reopening needs a reason and clears the approval.
func TestReviewSeparatesAuthorAndApprover(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.setReview(t, true)
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "SQL injection", Severity: "critical"})
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != findings.StatusDraft || len(f.Editors) != 1 || f.Editors[0].ID != e.pete.UserID {
		t.Fatalf("new finding = %+v", f)
	}
	if _, err := e.status(t, "pete", e.pete, f, findings.ActionFinalize, nil, ""); !errors.Is(err, findings.ErrInvalidStatusChange) {
		t.Fatalf("finalize with review on = %v", err)
	}
	if _, err := e.status(t, "pete", e.pete, f, findings.ActionApprove, nil, ""); !errors.Is(err, findings.ErrInvalidStatusChange) {
		t.Fatalf("approve a draft = %v", err)
	}
	if f, err = e.status(t, "pete", e.pete, f, findings.ActionSubmit, nil, ""); err != nil {
		t.Fatal(err)
	}
	if f.Status != findings.StatusInReview || f.Submitted == nil || f.Submitted.By.ID != e.pete.UserID {
		t.Fatalf("submitted = %+v", f)
	}

	// Locked in review: no content change, no deletion.
	if _, err := e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, findings.Input{Title: "x", Severity: "low"}); !errors.Is(err, findings.ErrLocked) {
		t.Errorf("update in review = %v", err)
	}
	if err := e.svc.Delete(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version); !errors.Is(err, findings.ErrLocked) {
		t.Errorf("delete in review = %v", err)
	}

	// The author cannot approve; the refusal is audited.
	if _, err := e.status(t, "pete", e.pete, f, findings.ActionApprove, nil, ""); !errors.Is(err, findings.ErrApproverIsEditor) {
		t.Fatalf("self-approval = %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionFindingStatus, audit.OutcomeDenied); !ok || ev.Details["reason"] != "approver_is_editor" ||
		ev.ActorID != e.pete.UserID {
		t.Errorf("denied event = %+v", ev)
	}
	// Paul is not on the engagement: the finding does not exist for him.
	if _, err := e.status(t, "paul", e.paul, f, findings.ActionApprove, nil, ""); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("approval outside the scope = %v", err)
	}
	if err := e.engagements.Assign(ctx, e.all, e.ada, e.own, e.paul.UserID); err != nil {
		t.Fatal(err)
	}
	// A stale version is refused before anything else.
	stale := f
	stale.Version--
	if _, err := e.status(t, "paul", e.paul, stale, findings.ActionApprove, nil, ""); !errors.Is(err, findings.ErrVersionMismatch) {
		t.Errorf("stale approval = %v", err)
	}
	if f, err = e.status(t, "paul", e.paul, f, findings.ActionApprove, nil, ""); err != nil {
		t.Fatal(err)
	}
	if f.Status != findings.StatusFinal || !f.Approved || f.Finalized == nil || f.Finalized.By.ID != e.paul.UserID ||
		f.Submitted == nil || f.Submitted.By.ID != e.pete.UserID {
		t.Fatalf("approved = %+v", f)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionFindingStatus, audit.OutcomeSuccess)
	if !ok || ev.Details["action"] != "approve" || ev.Details["from"] != "in_review" || ev.Details["to"] != "final" ||
		ev.Details["approved"] != "true" || ev.Details["finding_id"] != f.ID.String() {
		t.Errorf("approve event = %+v", ev)
	}

	// Final: locked too. Reopening needs a reason.
	if _, err := e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, findings.Input{Title: "x", Severity: "low"}); !errors.Is(err, findings.ErrLocked) {
		t.Errorf("update when final = %v", err)
	}
	var fe *findings.FieldError
	if _, err := e.status(t, "pete", e.pete, f, findings.ActionReopen, nil, ""); !errors.As(err, &fe) || fe.Field != "reason" {
		t.Fatalf("reopen without reason = %v", err)
	}
	const reason = "Client reported a second injectable parameter"
	if f, err = e.status(t, "pete", e.pete, f, findings.ActionReopen, nil, reason); err != nil {
		t.Fatal(err)
	}
	if f.Status != findings.StatusDraft || f.Approved || f.Finalized != nil || f.Submitted != nil {
		t.Errorf("reopened = %+v", f)
	}
	tl, err := e.lifecycle.Timeline(ctx, e.peteSc, e.own)
	if err != nil {
		t.Fatal(err)
	}
	// The approval raised no warnings: only the reopen is on the timeline.
	if len(tl) != 1 || tl[0].Kind != lifecycle.KindFindingReopen || tl[0].Reason != reason || tl[0].Finding == nil ||
		tl[0].Finding.ID != f.ID {
		t.Fatalf("timeline = %+v", tl)
	}
	ev, _ = audittest.Find(t, e.db, audit.ActionFindingStatus, audit.OutcomeSuccess)
	if ev.Details["action"] != "reopen" || ev.Details["timeline_event_id"] != tl[0].ID.String() ||
		!audittest.Keyring(t).CheckDetailMAC(ev.Details["reason_key_id"], lifecycle.ReasonMACPurpose, []byte(reason), ev.Details["reason_mac"]) {
		t.Errorf("reopen event = %+v", ev.Details)
	}

	// Paul now edits the reopened draft: he becomes an editor, so Ada (who
	// never touched it) is the one left to approve.
	if f, err = e.svc.Update(ctx, e.paulSc, e.paul, e.own, f.ID, f.Version, findings.Input{Title: "SQL injection (2 parameters)", Severity: "critical"}); err != nil {
		t.Fatal(err)
	}
	if f, err = e.status(t, "paul", e.paul, f, findings.ActionSubmit, nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.status(t, "paul", e.paul, f, findings.ActionApprove, nil, ""); !errors.Is(err, findings.ErrApproverIsEditor) {
		t.Errorf("approval by a later editor = %v", err)
	}
	// Returning with a reason adds it as a comment.
	if f, err = e.status(t, "all", e.ada, f, findings.ActionReturn, nil, "Add the **second** request."); err != nil {
		t.Fatal(err)
	}
	cs, err := e.svc.ListComments(ctx, e.peteSc, e.own, f.ID)
	if err != nil || len(cs) != 1 || cs[0].Body != "Add the **second** request." || cs[0].Author.ID != e.ada.UserID || f.Status != findings.StatusDraft {
		t.Errorf("return comment = %+v %v, status %s", cs, err, f.Status)
	}
	// The audit log names actions and statuses only.
	for _, x := range audittest.Events(t, e.db) {
		for _, v := range x.Details {
			if strings.Contains(v, "injectable") || strings.Contains(v, "second") {
				t.Errorf("%s carries content: %q", x.Action, v)
			}
		}
	}
}

// TestFinalizationChecksTheFindingAgain: an asset that went out of scope
// after it was saved, and an acknowledged one, behave as at a save: the new
// warning must be acknowledged with a reason, and is stored.
func TestFinalizationChecksTheFindingAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.addScope(t, "cidr", "10.0.0.0/24", true)
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{
		Title: "Open SMB", Severity: "medium", Assets: []findings.AssetInput{{Type: "ip", Value: "10.0.0.9"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The client excludes the host after the finding was saved.
	e.addScope(t, "ip", "10.0.0.9", false)
	if _, err := e.status(t, "pete", e.pete, f, findings.ActionSubmit, nil, ""); !errors.Is(err, findings.ErrInvalidStatusChange) {
		t.Errorf("submit with review off = %v", err)
	}
	_, err = e.status(t, "pete", e.pete, f, findings.ActionFinalize, nil, "")
	wantWarnings(t, err, "asset.out_of_scope@0")
	var fe *findings.FieldError
	if _, err := e.status(t, "pete", e.pete, f, findings.ActionFinalize, []string{"asset.out_of_scope@0"}, ""); !errors.As(err, &fe) || fe.Field != "reason" {
		t.Fatalf("acknowledged without reason = %v", err)
	}
	const reason = "Tested before the exclusion, inside the window"
	if f, err = e.status(t, "pete", e.pete, f, findings.ActionFinalize, []string{"asset.out_of_scope@0"}, reason); err != nil {
		t.Fatal(err)
	}
	if f.Status != findings.StatusFinal || f.Approved || !f.Assets[0].Acknowledged {
		t.Errorf("finalized = %+v", f)
	}
	tl, _ := e.lifecycle.Timeline(ctx, e.peteSc, e.own)
	if len(tl) != 1 || tl[0].Kind != lifecycle.KindFindingFinal || strings.Join(tl[0].Warnings, ",") != "asset.out_of_scope" || tl[0].Reason != reason {
		t.Fatalf("timeline = %+v", tl)
	}
	// Reopened and finalized again: the warning was acknowledged already.
	if f, err = e.status(t, "pete", e.pete, f, findings.ActionReopen, nil, "Typo in the impact"); err != nil {
		t.Fatal(err)
	}
	if f, err = e.status(t, "pete", e.pete, f, findings.ActionFinalize, nil, ""); err != nil {
		t.Fatalf("second finalization = %v", err)
	}
	// Reopens and acknowledged finalizations are on the timeline, newest
	// first; a finalization without warnings is in the audit log only.
	tl, _ = e.lifecycle.Timeline(ctx, e.peteSc, e.own)
	kinds := make([]string, 0, len(tl))
	for _, x := range tl {
		kinds = append(kinds, x.Kind)
	}
	if got := strings.Join(kinds, ","); got != "finding_reopen,finding_final" {
		t.Errorf("timeline kinds = %s", got)
	}
}

// TestTurningReviewOffReleasesWaitingFindings: a finding left in review can
// be finalized by anyone once review is off; turning review on does not touch
// final findings.
func TestTurningReviewOffReleasesWaitingFindings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	done, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "Done", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.status(t, "pete", e.pete, done, findings.ActionFinalize, nil, ""); err != nil {
		t.Fatal(err)
	}
	e.setReview(t, true)
	waiting, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "Waiting", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if waiting, err = e.status(t, "pete", e.pete, waiting, findings.ActionSubmit, nil, ""); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.List(ctx, e.peteSc, e.own)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]findings.Status{}
	for _, it := range list {
		got[it.Title] = it.Status
	}
	if got["Done"] != findings.StatusFinal || got["Waiting"] != findings.StatusInReview {
		t.Errorf("statuses = %v", got)
	}
	e.setReview(t, false)
	if waiting, err = e.status(t, "pete", e.pete, waiting, findings.ActionFinalize, nil, ""); err != nil {
		t.Fatal(err)
	}
	if waiting.Approved || waiting.Submitted == nil || waiting.Finalized == nil {
		t.Errorf("released = %+v", waiting)
	}
}

// TestComments: every member of the engagement comments, in any status;
// only the author or an admin deletes; nobody outside the scope sees them.
func TestComments(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "XSS", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if f, err = e.status(t, "pete", e.pete, f, findings.ActionFinalize, nil, ""); err != nil {
		t.Fatal(err)
	}
	mine, err := e.svc.AddComment(ctx, e.peteSc, e.pete, e.own, f.ID, "<script>alert(1)</script> [x](javascript:alert(1))")
	if err != nil {
		t.Fatalf("comment on a final finding = %v", err)
	}
	if mine.Author.Name != "pete" {
		t.Errorf("author = %+v", mine.Author)
	}
	walk(mine.Doc, func(n markdown.Node) {
		if n.Type == markdown.TypeLink {
			t.Errorf("a javascript: link became a link: %+v", n)
		}
	})
	if _, err := e.svc.AddComment(ctx, e.paulSc, e.paul, e.own, f.ID, "hello"); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("comment outside the scope = %v", err)
	}
	if _, err := e.svc.ListComments(ctx, e.paulSc, e.own, f.ID); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("list outside the scope = %v", err)
	}
	var fe *findings.FieldError
	for body, reason := range map[string]string{
		"  \n ": findings.ReasonRequired,
		strings.Repeat("x", findings.MaxComment+1): findings.ReasonTooLong,
		"bad \x00 byte": findings.ReasonInvalid,
	} {
		if _, err := e.svc.AddComment(ctx, e.peteSc, e.pete, e.own, f.ID, body); !errors.As(err, &fe) || fe.Field != "body" || fe.Reason != reason {
			t.Errorf("%.20q = %v", body, err)
		}
	}
	if err := e.engagements.Assign(ctx, e.all, e.ada, e.own, e.paul.UserID); err != nil {
		t.Fatal(err)
	}
	his, err := e.svc.AddComment(ctx, e.paulSc, e.paul, e.own, f.ID, "Confirmed on staging.")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteComment(ctx, e.paulSc, e.paul, e.own, f.ID, mine.ID); !errors.Is(err, findings.ErrNotCommentAuthor) {
		t.Errorf("deleting another's comment = %v", err)
	}
	if err := e.svc.DeleteComment(ctx, e.peteSc, e.pete, e.own, f.ID, mine.ID); err != nil {
		t.Errorf("deleting one's own = %v", err)
	}
	if err := e.svc.DeleteComment(ctx, e.all, e.ada, e.own, f.ID, his.ID); err != nil {
		t.Errorf("admin deleting = %v", err)
	}
	if err := e.svc.DeleteComment(ctx, e.all, e.ada, e.own, f.ID, his.ID); !errors.Is(err, findings.ErrCommentNotFound) {
		t.Errorf("deleting twice = %v", err)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionFindingCommentDelete, audit.OutcomeSuccess)
	if !ok || ev.Details["own"] != "false" || ev.Details["comment_id"] != his.ID.String() {
		t.Errorf("delete event = %+v", ev)
	}
	if cs, _ := e.svc.ListComments(ctx, e.peteSc, e.own, f.ID); len(cs) != 0 {
		t.Errorf("comments left = %+v", cs)
	}
	got, err := e.svc.Get(ctx, e.peteSc, e.own, f.ID)
	if err != nil || got.CommentCount != 0 || got.Status != findings.StatusFinal {
		t.Errorf("finding = %+v %v", got, err)
	}
}

// TestCommentLimits: a finding takes at most MaxComments comments, an
// engagement at most MaxEngagementComments over all its findings (comments
// are outside the storage quota).
func TestCommentLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	// fill stores n comments by pete on finding fid directly.
	fill := func(fid id.ID, n int) {
		t.Helper()
		const q = `INSERT INTO finding_comments (id, engagement_id, finding_id, body, doc, doc_version, author_id)
			SELECT UUID_TO_BIN(UUID()), ?, ?, 'x', '{"type":"document"}', 1, ?
			FROM (SELECT a.d + 10*b.d + 100*c.d + 1000*d.d AS n
			      FROM (SELECT 0 d UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
			            UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9) a,
			           (SELECT 0 d UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
			            UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9) b,
			           (SELECT 0 d UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
			            UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9) c,
			           (SELECT 0 d UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
			            UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9) d) seq
			WHERE seq.n < ?`
		if _, err := e.db.ExecContext(ctx, q, e.own, fid, e.pete.UserID, n); err != nil {
			t.Fatal(err)
		}
	}
	create := func(title string) findings.Finding {
		t.Helper()
		f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: title, Severity: "low"})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}

	busy := create("Busy")
	fill(busy.ID, findings.MaxComments)
	if _, err := e.svc.AddComment(ctx, e.peteSc, e.pete, e.own, busy.ID, "one more"); !errors.Is(err, findings.ErrTooManyComments) {
		t.Errorf("comment over the finding limit = %v", err)
	}

	// The rest of the engagement's budget on other findings, under the
	// per-finding limit each.
	for left := findings.MaxEngagementComments - findings.MaxComments; left > 0; left -= findings.MaxComments - 1 {
		fill(create("Filler").ID, min(left, findings.MaxComments-1))
	}
	quiet := create("Quiet")
	if _, err := e.svc.AddComment(ctx, e.peteSc, e.pete, e.own, quiet.ID, "hello"); !errors.Is(err, findings.ErrTooManyEngagementComments) {
		t.Errorf("comment over the engagement limit = %v", err)
	}
}

// TestDeliveryWarnsAboutOpenFindings: moving to Delivered while findings
// are not final raises findings.not_final.
func TestDeliveryWarnsAboutOpenFindings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "Open", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	// Straight to Reporting: the walk there is the lifecycle tests' business.
	if _, err := e.db.ExecContext(ctx, "UPDATE engagements SET state = 'reporting' WHERE id = ?", e.own); err != nil {
		t.Fatal(err)
	}
	move := func(ack []string, reason string) error {
		g, err := e.engagements.Get(ctx, e.peteSc, e.own)
		if err != nil {
			t.Fatal(err)
		}
		return e.lifecycle.Transition(ctx, e.peteSc, e.pete, e.own, g.Version, lifecycle.TransitionInput{To: "delivered", Acknowledge: ack, Reason: reason})
	}
	var we *lifecycle.WarningsError
	if err := move(nil, ""); !errors.As(err, &we) || strings.Join(we.Warnings, ",") != "findings.not_final,report.final_missing" {
		t.Fatalf("delivery with an open finding = %v", err)
	}
	if _, err := e.status(t, "pete", e.pete, f, findings.ActionFinalize, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := move(nil, ""); !errors.As(err, &we) || strings.Join(we.Warnings, ",") != "report.final_missing" {
		t.Fatalf("delivery with final findings = %v", err)
	}
}
