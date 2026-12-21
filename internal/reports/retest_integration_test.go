//go:build integration

package reports_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/remediation"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/reports"
	"github.com/synt0x-lab/pentmax/internal/retest"
)

// TestRetest follows retest rounds from the client's request
// through the start with the preconditions of retesting, the results with
// their evidence and the completion, a cancelled and a declined round, to
// the purge: only published findings, one open round, retest_pending blocks
// the client, the engagement's state follows the round, and the portal sees
// results only when a round is completed.
func TestRetest(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	rec := audittest.New(t, e.db, nil, nil)
	keys := audittest.Keyring(t)
	svc := retest.New(retest.Options{DB: e.db, Audit: rec, Keys: keys})
	rem := remediation.New(remediation.Options{DB: e.db, Audit: rec, Keys: keys})

	sqli := e.finding(t, "SQL injection", true)
	xss := e.finding(t, "Stored XSS", true)
	v1 := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v1 = e.get(t, v1.ID)
	v1, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version, reports.FinalizeInput{})
	must(t, err)
	e.setState(t, lifecycle.Reporting)
	_, err = e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v1.ID)
	must(t, err)
	later := e.finding(t, "Found after the report", false)

	var cid id.ID
	must(t, e.db.QueryRowContext(ctx, "SELECT client_id FROM engagements WHERE id = ?", e.eid).Scan(&cid))
	carol, carolActor := e.portalScope(t, "carol@acme.test", cid)
	other, err := clients.New(clients.Options{DB: e.db, Audit: rec}).Create(ctx, e.all, e.ada, clients.ClientInput{Name: "Other Corp"})
	must(t, err)
	stranger, strangerActor := e.portalScope(t, "sam@other.test", other.ID)

	// Published findings only, after delivery.
	published, err := svc.Published(ctx, e.peteSc, e.eid)
	must(t, err)
	if len(published) != 2 || slices.ContainsFunc(published, func(p retest.Published) bool { return p.ID == later }) {
		t.Errorf("published findings = %+v", published)
	}
	request := retest.Input{FindingIDs: []id.ID{sqli, xss, sqli}, Note: "Both fixed in release 2.5."}
	e.setState(t, lifecycle.Reporting)
	if _, err := svc.PortalRequest(ctx, carol, carolActor, e.eid, request); !errors.Is(err, retest.ErrEngagementState) {
		t.Errorf("request before delivery = %v", err)
	}
	e.setState(t, lifecycle.Delivered)
	var ie *retest.InputError
	for _, c := range []struct {
		in     retest.Input
		field  string
		reason string
	}{
		{retest.Input{}, "finding_ids", retest.ReasonRequired},
		{retest.Input{FindingIDs: []id.ID{sqli, later}}, "finding_ids", retest.ReasonNotPublished},
		{retest.Input{FindingIDs: []id.ID{sqli}, Note: strings.Repeat("x", retest.MaxNote+1)}, "note", retest.ReasonTooLong},
		{retest.Input{FindingIDs: []id.ID{sqli}, Note: "bidi " + string(rune(0x202e))}, "note", retest.ReasonInvalid},
	} {
		if _, err := svc.PortalRequest(ctx, carol, carolActor, e.eid, c.in); !errors.As(err, &ie) || ie.Field != c.field || ie.Reason != c.reason {
			t.Errorf("request %+v = %v, want %s %s", c.in, err, c.field, c.reason)
		}
	}
	if _, err := svc.PortalRequest(ctx, stranger, strangerActor, e.eid, request); !errors.Is(err, retest.ErrNotFound) {
		t.Errorf("foreign request = %v", err)
	}
	pr, err := svc.PortalRequest(ctx, carol, carolActor, e.eid, request)
	must(t, err)
	if pr.Number != 1 || pr.State != retest.StateRequested || !pr.Withdrawable || pr.RequestedByName != "Carol carol@acme.test" ||
		pr.Note != request.Note || len(pr.Findings) != 2 || pr.Findings[0].Result != "" {
		t.Errorf("requested round = %+v", pr)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionRetestCreate, audit.OutcomeSuccess)
	if !ok || ev.Details["surface"] != retest.SurfacePortal || ev.Details["findings"] != "2" || ev.Details["note_mac"] == "" ||
		strings.Contains(strings.Join(mapValues(ev.Details), " "), "release 2.5") {
		t.Errorf("create event = %+v", ev)
	}
	if _, err := svc.Create(ctx, e.peteSc, e.pete, e.eid, retest.Input{FindingIDs: []id.ID{xss}}); !errors.Is(err, retest.ErrRetestOpen) {
		t.Errorf("second open round = %v", err)
	}
	if _, err := svc.Get(ctx, e.paulSc, e.eid, pr.ID); !errors.Is(err, retest.ErrNotFound) {
		t.Errorf("foreign team read = %v", err)
	}
	if _, err := svc.PortalList(ctx, stranger, e.eid); !errors.Is(err, retest.ErrNotFound) {
		t.Errorf("foreign portal list = %v", err)
	}

	// The start: from delivered, remediation or retest, with the
	// preconditions of retesting. This one starts from delivered (the
	// second round below from remediation).
	r, err := svc.Get(ctx, e.peteSc, e.eid, pr.ID)
	must(t, err)
	e.setState(t, lifecycle.Testing)
	if _, err := svc.Start(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version, retest.StartInput{}); !errors.Is(err, retest.ErrEngagementState) {
		t.Errorf("start while testing = %v", err)
	}
	e.setState(t, lifecycle.Delivered)
	var we *lifecycle.WarningsError
	if _, err := svc.Start(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version, retest.StartInput{}); !errors.As(err, &we) ||
		strings.Join(we.Warnings, ",") != "authorization.missing,emergency_contact.missing,testing_window.missing" {
		t.Fatalf("start without acknowledgement = %v", err)
	}
	var fe *lifecycle.FieldError
	if _, err := svc.Start(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version, retest.StartInput{Acknowledge: we.Warnings}); !errors.As(err, &fe) ||
		fe.Field != "reason" {
		t.Errorf("start without a reason = %v", err)
	}
	if _, err := svc.Start(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version+1, retest.StartInput{}); !errors.Is(err, retest.ErrVersionMismatch) {
		t.Errorf("stale start = %v", err)
	}
	r, err = svc.Start(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version, retest.StartInput{Acknowledge: we.Warnings, Reason: "Verbal OK from the client."})
	must(t, err)
	if r.State != retest.StateInProgress || r.StartedBy == nil || r.StartedBy.ID != e.pete.UserID {
		t.Errorf("started round = %+v", r)
	}
	for _, f := range r.Findings {
		if f.RemediationStatus != remediation.StatusRetestPending || f.PrevStatus != remediation.StatusOpen {
			t.Errorf("finding after the start = %+v", f)
		}
	}
	g, err := e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	if g.State != lifecycle.Retest {
		t.Errorf("engagement after the start = %s", g.State)
	}
	// Both moves are on the timeline; the acknowledged warnings go with
	// the move into retest.
	events, err := e.lifecycle.Timeline(ctx, e.peteSc, e.eid)
	must(t, err)
	var moves []string
	for _, ev := range events {
		if ev.Kind == lifecycle.KindTransition && (ev.From == lifecycle.Delivered || ev.From == lifecycle.Remediation) {
			moves = append(moves, string(ev.From)+">"+string(ev.To)+":"+strings.Join(ev.Warnings, ","))
		}
	}
	slices.Sort(moves)
	if want := []string{
		"delivered>remediation:", "remediation>retest:authorization.missing,emergency_contact.missing,testing_window.missing",
	}; !slices.Equal(moves, want) {
		t.Errorf("moves at the start = %v, want %v", moves, want)
	}
	// The client cannot change a finding being retested, nor withdraw.
	if _, err := rem.PortalChange(ctx, carol, carolActor, e.eid, sqli, 2, remediation.Input{Status: "fix_reported"}); !errors.Is(err, remediation.ErrRetestPending) {
		t.Errorf("portal change while retest pending = %v", err)
	}
	if pf, err := rem.PortalGet(ctx, carol, e.eid, sqli); err != nil || pf.Writable || pf.Status != remediation.StatusRetestPending {
		t.Errorf("portal finding while retest pending = %v %+v", err, pf)
	}
	if _, err := svc.PortalWithdraw(ctx, carol, carolActor, e.eid, r.ID, r.Version); !errors.Is(err, retest.ErrState) {
		t.Errorf("withdrawal of a started round = %v", err)
	}
	// The engagement does not leave retest while the round is in progress.
	if err := e.lifecycle.Transition(ctx, e.peteSc, e.pete, e.eid, g.Version, lifecycle.TransitionInput{To: string(lifecycle.Remediation)}); !errors.Is(err, lifecycle.ErrRetestInProgress) {
		t.Errorf("leaving retest manually = %v", err)
	}

	// Results with evidence.
	if _, err := svc.Complete(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version); !errors.Is(err, retest.ErrResultsMissing) {
		t.Errorf("completion without results = %v", err)
	}
	fv := map[id.ID]uint32{}
	for _, f := range r.Findings {
		fv[f.ID] = f.Version
	}
	note := "Fixed, see ![login](evidence:1)."
	if _, err := svc.SetResult(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, fv[sqli], retest.ResultInput{Result: "resolved", Note: note}); !errors.As(err, &ie) ||
		ie.Reason != retest.ReasonUnknownEvidence {
		t.Errorf("result referencing missing evidence = %v", err)
	}
	if _, err := svc.SetResult(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, fv[sqli], retest.ResultInput{Result: "fixed"}); !errors.As(err, &ie) ||
		ie.Field != "result" {
		t.Errorf("unknown result = %v", err)
	}
	body := "screenshot bytes"
	vid, err := e.files.UploadRetestEvidence(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, "login.txt", int64(len(body)), strings.NewReader(body))
	must(t, err)
	if vid.Number != 1 {
		t.Errorf("evidence number = %d", vid.Number)
	}
	if _, err := e.files.UploadRetestEvidence(ctx, e.paulSc, e.paul, e.eid, r.ID, sqli, "x.txt", 1, strings.NewReader("x")); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("foreign evidence upload = %v", err)
	}
	f, err := svc.SetResult(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, fv[sqli], retest.ResultInput{Result: "resolved", Note: note})
	must(t, err)
	if f.Result != retest.ResultResolved || f.TestedBy == nil || f.Evidence != 1 || f.Version != fv[sqli]+1 {
		t.Errorf("result = %+v", f)
	}
	if _, err := svc.SetResult(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, fv[sqli], retest.ResultInput{Result: "resolved"}); !errors.Is(err, retest.ErrVersionMismatch) {
		t.Errorf("stale result = %v", err)
	}
	if err := e.files.DeleteRetestEvidence(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, vid.ID, vid.Version); !errors.Is(err, attachments.ErrEvidenceReferenced) {
		t.Errorf("delete of referenced evidence = %v", err)
	}
	_, err = svc.SetResult(ctx, e.peteSc, e.pete, e.eid, r.ID, xss, fv[xss], retest.ResultInput{Result: "not_tested"})
	must(t, err)
	// The portal sees the round in progress, without results.
	list, err := svc.PortalList(ctx, carol, e.eid)
	must(t, err)
	if len(list) != 1 || list[0].State != retest.StateInProgress || list[0].Findings[0].Result != "" || list[0].Findings[1].Result != "" {
		t.Errorf("portal round in progress = %+v", list)
	}

	r, err = svc.Get(ctx, e.peteSc, e.eid, r.ID)
	must(t, err)
	r, err = svc.Complete(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version)
	must(t, err)
	status := map[id.ID]remediation.Status{}
	for _, f := range r.Findings {
		status[f.ID] = f.RemediationStatus
	}
	if r.State != retest.StateCompleted || status[sqli] != remediation.StatusResolved || status[xss] != remediation.StatusOpen {
		t.Errorf("completed round = %+v", r)
	}
	g, err = e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	if g.State != lifecycle.Remediation {
		t.Errorf("engagement after the completion = %s", g.State)
	}
	list, err = svc.PortalList(ctx, carol, e.eid)
	must(t, err)
	results := map[id.ID]retest.Result{}
	for _, f := range list[0].Findings {
		results[f.ID] = f.Result
	}
	if list[0].State != retest.StateCompleted || results[sqli] != retest.ResultResolved || results[xss] != retest.ResultNotTested {
		t.Errorf("portal completed round = %+v", list[0])
	}
	if _, err := e.files.UploadRetestEvidence(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, "late.txt", 1, strings.NewReader("x")); !errors.Is(err, attachments.ErrRetestClosed) {
		t.Errorf("evidence after the completion = %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionRetestComplete, audit.OutcomeSuccess); !ok || ev.Details["resolved"] != "1" || ev.Details["not_tested"] != "1" {
		t.Errorf("complete event = %+v", ev)
	}

	// A round the team creates and cancels: the statuses before it return.
	r2, err := svc.Create(ctx, e.peteSc, e.pete, e.eid, retest.Input{FindingIDs: []id.ID{xss}, Note: "Internal reminder."})
	must(t, err)
	if pl, err := svc.PortalList(ctx, carol, e.eid); err != nil || pl[0].Note != "" || pl[0].RequestedByName != "" || pl[0].Withdrawable {
		t.Errorf("team round on the portal = %v %+v", err, pl)
	}
	r2, err = svc.Start(ctx, e.peteSc, e.pete, e.eid, r2.ID, r2.Version, retest.StartInput{Acknowledge: we.Warnings, Reason: "Again verbal OK."})
	must(t, err)
	if _, err := svc.Cancel(ctx, e.peteSc, e.pete, e.eid, r2.ID, r2.Version, " "); !errors.As(err, &ie) || ie.Field != "reason" {
		t.Errorf("cancel without a reason = %v", err)
	}
	r2, err = svc.Cancel(ctx, e.peteSc, e.pete, e.eid, r2.ID, r2.Version, "The test system is down.")
	must(t, err)
	if r2.State != retest.StateCancelled || r2.Findings[0].RemediationStatus != remediation.StatusOpen || r2.CloseReason != "The test system is down." {
		t.Errorf("cancelled round = %+v", r2)
	}
	g, err = e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	if g.State != lifecycle.Remediation {
		t.Errorf("engagement after the cancellation = %s", g.State)
	}

	// A request the team declines, and one the client withdraws.
	pr3, err := svc.PortalRequest(ctx, carol, carolActor, e.eid, retest.Input{FindingIDs: []id.ID{xss}})
	must(t, err)
	if _, err := svc.Decline(ctx, e.peteSc, e.pete, e.eid, pr3.ID, pr3.Version, "Please wait for the next release."); err != nil {
		t.Errorf("decline = %v", err)
	}
	pr4, err := svc.PortalRequest(ctx, carol, carolActor, e.eid, retest.Input{FindingIDs: []id.ID{xss}})
	must(t, err)
	pr4, err = svc.PortalWithdraw(ctx, carol, carolActor, e.eid, pr4.ID, pr4.Version)
	must(t, err)
	if pr4.State != retest.StateCancelled || pr4.Withdrawable {
		t.Errorf("withdrawn round = %+v", pr4)
	}

	// The timeline names the rounds.
	events, err = e.lifecycle.Timeline(ctx, e.peteSc, e.eid)
	must(t, err)
	kinds := map[string]int{}
	for _, ev := range events {
		if strings.HasPrefix(ev.Kind, "retest_") {
			kinds[ev.Kind]++
			if ev.Retest == nil || ev.Retest.Number < 1 {
				t.Errorf("retest event without its round: %+v", ev)
			}
		}
	}
	if kinds[lifecycle.KindRetestRequested] != 4 || kinds[lifecycle.KindRetestStarted] != 2 || kinds[lifecycle.KindRetestCompleted] != 1 ||
		kinds[lifecycle.KindRetestCancelled] != 2 || kinds[lifecycle.KindRetestDeclined] != 1 {
		t.Errorf("retest timeline events = %v", kinds)
	}

	// Closing warns about a requested round and fixes nobody retested, and
	// declines the round with no reason.
	pr5, err := svc.PortalRequest(ctx, carol, carolActor, e.eid, retest.Input{FindingIDs: []id.ID{xss}, Note: "Fixed again."})
	must(t, err)
	pf, err := rem.PortalGet(ctx, carol, e.eid, xss)
	must(t, err)
	_, err = rem.PortalChange(ctx, carol, carolActor, e.eid, xss, pf.Version, remediation.Input{Status: "fix_reported"})
	must(t, err)
	g, err = e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	closing := lifecycle.TransitionInput{To: string(lifecycle.Closed)}
	if err := e.lifecycle.Transition(ctx, e.peteSc, e.pete, e.eid, g.Version, closing); !errors.As(err, &we) ||
		strings.Join(we.Warnings, ",") != "remediation.fix_reported,retest.requested" {
		t.Fatalf("closing with a requested round = %v", err)
	}
	closing.Acknowledge, closing.Reason = we.Warnings, "Internal: the client stopped paying."
	must(t, e.lifecycle.Transition(ctx, e.peteSc, e.pete, e.eid, g.Version, closing))
	list, err = svc.PortalList(ctx, carol, e.eid)
	must(t, err)
	for _, r := range list {
		if r.ID == pr5.ID && (r.State != retest.StateDeclined || r.CloseReason != "") {
			t.Errorf("round after the closure = %+v", r)
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionRetestDecline, audit.OutcomeSuccess); !ok || ev.Details["closure"] != "true" ||
		ev.Details["retest_id"] != pr5.ID.String() {
		t.Errorf("decline event of the closure = %+v", ev)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementTransition, audit.OutcomeSuccess); !ok || ev.Details["retests_declined"] != "1" {
		t.Errorf("closure event = %+v", ev)
	}

	// The purge removes rounds, results, evidence and their files.
	e.setState(t, lifecycle.Closed)
	g, err = e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	must(t, e.lifecycle.Purge(ctx, e.all, e.ada, e.eid, g.Version, "Web app test"))
	for _, table := range []string{"retests", "retest_findings", "retest_evidence"} {
		if n := e.count(t, "SELECT COUNT(*) FROM "+table+" WHERE engagement_id = ?", e.eid); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeSuccess); !ok || ev.Details["retests_deleted"] != "5" {
		t.Errorf("purge event = %+v", ev)
	}
}
