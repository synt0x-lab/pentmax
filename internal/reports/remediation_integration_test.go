//go:build integration

package reports_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/remediation"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/reports"
)

// TestRemediation follows a finding from the report the render job records
// it in to the client's fix report and the team's answer: only
// published findings take changes, the portal sees the published snapshot,
// the remediation never touches the content, and withdrawal, closure and
// the purge end it.
func TestRemediation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	svc := remediation.New(remediation.Options{DB: e.db, Audit: audittest.New(t, e.db, nil, nil), Keys: audittest.Keyring(t)})

	final := e.finding(t, "SQL injection", true)
	draft := e.finding(t, "Verbose errors", false)
	v1 := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v1 = e.get(t, v1.ID)
	v1, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version, reports.FinalizeInput{
		Acknowledge: []string{"report.findings_not_final"}, Reason: "Draft finding agreed with the client.",
	})
	must(t, err)
	later := e.finding(t, "Found after the report", false)

	// The render job recorded the version's findings with their snapshot.
	if n := e.count(t, "SELECT COUNT(*) FROM report_version_findings WHERE report_version_id = ?", v1.ID); n != 2 {
		t.Fatalf("%d findings recorded for the version, want 2", n)
	}

	var cid id.ID
	must(t, e.db.QueryRowContext(ctx, "SELECT client_id FROM engagements WHERE id = ?", e.eid).Scan(&cid))
	carol, carolActor := e.portalScope(t, "carol@acme.test", cid)
	other, err := clients.New(clients.Options{DB: e.db, Audit: audittest.New(t, e.db, nil, nil)}).Create(ctx, e.all, e.ada,
		clients.ClientInput{Name: "Other Corp"})
	must(t, err)
	stranger, strangerActor := e.portalScope(t, "sam@other.test", other.ID)
	fix := remediation.Input{Status: string(remediation.StatusFixReported), Note: "Patched in release 2.4.1."}

	// Not published yet: the team sees it unpublished, the portal not at all.
	e.setState(t, lifecycle.Reporting)
	m, err := svc.Get(ctx, e.peteSc, e.eid, final)
	must(t, err)
	if m.Published || m.Writable || m.Status != remediation.StatusOpen || m.Version != 1 || len(m.Events) != 0 {
		t.Errorf("unpublished remediation = %+v", m)
	}
	if _, err := svc.Change(ctx, e.peteSc, e.pete, e.eid, final, 1, fix); !errors.Is(err, remediation.ErrNotPublished) {
		t.Errorf("change of an unpublished finding = %v", err)
	}
	if _, err := svc.PortalChange(ctx, carol, carolActor, e.eid, final, 1, fix); !errors.Is(err, remediation.ErrNotFound) {
		t.Errorf("portal change of an unpublished finding = %v", err)
	}
	if list, err := svc.PortalList(ctx, carol, e.eid); err != nil || len(list) != 0 {
		t.Errorf("portal list before publication = %v %+v", err, list)
	}
	if _, err := svc.Get(ctx, e.paulSc, e.eid, final); !errors.Is(err, remediation.ErrNotFound) {
		t.Errorf("foreign team read = %v", err)
	}

	_, err = e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v1.ID)
	must(t, err)

	// A later edit of a draft finding stays out of the portal: it shows what
	// was published.
	d, err := e.findings.Get(ctx, e.peteSc, e.eid, draft)
	must(t, err)
	_, err = e.findings.Update(ctx, e.peteSc, e.pete, e.eid, draft, d.Version, findings.Input{
		Title: "Renamed after publication", Severity: "low", Description: "Changed.",
	})
	must(t, err)
	list, err := svc.PortalList(ctx, carol, e.eid)
	must(t, err)
	titles := []string{}
	for _, f := range list {
		titles = append(titles, f.Title)
		if f.ReportNumber != 1 || f.Ref < 1 || !f.Writable || f.ID == later {
			t.Errorf("portal finding = %+v", f)
		}
	}
	slices.Sort(titles)
	if strings.Join(titles, "|") != "SQL injection|Verbose errors" {
		t.Errorf("portal titles = %v", titles)
	}
	if _, err := svc.PortalList(ctx, stranger, e.eid); !errors.Is(err, remediation.ErrNotFound) {
		t.Errorf("foreign portal list = %v", err)
	}
	if _, err := svc.PortalGet(ctx, carol, e.eid, later); !errors.Is(err, remediation.ErrNotFound) {
		t.Errorf("portal read of a finding no published version contains = %v", err)
	}
	if _, err := svc.PortalChange(ctx, stranger, strangerActor, e.eid, final, 1, fix); !errors.Is(err, remediation.ErrNotFound) {
		t.Errorf("foreign portal change = %v", err)
	}

	// The client reports a fix on the final finding: the content, its
	// version and its editors stay; the final status does not lock it.
	before, err := e.findings.Get(ctx, e.peteSc, e.eid, final)
	must(t, err)
	var ie *remediation.InputError
	for _, c := range []struct {
		in     remediation.Input
		field  string
		reason string
	}{
		{remediation.Input{Status: "open"}, "status", remediation.ReasonNotAllowed},
		{remediation.Input{Status: "resolved"}, "status", remediation.ReasonNotAllowed},
		{remediation.Input{Status: "fixed"}, "status", remediation.ReasonInvalid},
		{remediation.Input{Status: "risk_accepted", Note: "  "}, "note", remediation.ReasonRequired},
		{remediation.Input{Status: "fix_reported", Note: "bidi " + string(rune(0x202e))}, "note", remediation.ReasonInvalid},
		{remediation.Input{Status: "fix_reported", Note: strings.Repeat("x", remediation.MaxNote+1)}, "note", remediation.ReasonTooLong},
	} {
		if _, err := svc.PortalChange(ctx, carol, carolActor, e.eid, final, 1, c.in); !errors.As(err, &ie) || ie.Field != c.field || ie.Reason != c.reason {
			t.Errorf("portal change %+v = %v, want %s %s", c.in.Status, err, c.field, c.reason)
		}
	}
	if _, err := svc.PortalChange(ctx, carol, carolActor, e.eid, final, 7, fix); !errors.Is(err, remediation.ErrVersionMismatch) {
		t.Errorf("stale portal change = %v", err)
	}
	pf, err := svc.PortalChange(ctx, carol, carolActor, e.eid, final, 1, fix)
	must(t, err)
	if pf.Status != remediation.StatusFixReported || pf.Version != 2 || len(pf.Events) != 1 ||
		pf.Events[0].ActorName != "Carol carol@acme.test" || pf.Events[0].Note != fix.Note || pf.Events[0].From != remediation.StatusOpen {
		t.Errorf("after the fix report = %+v", pf)
	}
	after, err := e.findings.Get(ctx, e.peteSc, e.eid, final)
	must(t, err)
	if after.Version != before.Version || !after.UpdatedAt.Equal(before.UpdatedAt) || len(after.Editors) != len(before.Editors) ||
		after.Status != findings.StatusFinal || after.RemediationStatus != string(remediation.StatusFixReported) {
		t.Errorf("the content changed: before %+v, after %+v", before.Summary, after.Summary)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionFindingRemediation, audit.OutcomeSuccess)
	if !ok || ev.ActorID != carolActor.UserID || ev.Details["surface"] != remediation.SurfacePortal ||
		ev.Details["from"] != "open" || ev.Details["to"] != "fix_reported" || ev.Details["note_mac"] == "" ||
		strings.Contains(strings.Join(mapValues(ev.Details), " "), "release 2.4.1") {
		t.Errorf("remediation event = %+v", ev)
	}

	// The team answers; the portal shows the team without a name.
	if _, err := svc.Change(ctx, e.peteSc, e.pete, e.eid, final, 2, remediation.Input{Status: "resolved"}); !errors.As(err, &ie) ||
		ie.Reason != remediation.ReasonNotAllowed {
		t.Errorf("team sets a retest status = %v", err)
	}
	m, err = svc.Change(ctx, e.peteSc, e.pete, e.eid, final, 2, remediation.Input{Status: "open", Note: "Still reproducible on /login."})
	must(t, err)
	if m.Status != remediation.StatusOpen || m.Version != 3 || len(m.Events) != 2 || m.Events[1].Surface != remediation.SurfaceInternal ||
		m.Events[1].ActorID != e.pete.UserID || m.Events[0].ActorID != carolActor.UserID {
		t.Errorf("team change = %+v", m)
	}
	pf, err = svc.PortalGet(ctx, carol, e.eid, final)
	must(t, err)
	if len(pf.Events) != 2 || pf.Events[1].ActorName != "" || pf.Events[1].Surface != remediation.SurfaceInternal {
		t.Errorf("portal history = %+v", pf.Events)
	}
	// A note without a change of the status adds to the history.
	if _, err := svc.PortalChange(ctx, carol, carolActor, e.eid, final, 3, remediation.Input{Status: "risk_accepted", Note: "Accepted by the CISO."}); err != nil {
		t.Errorf("risk acceptance = %v", err)
	}
	if _, err := svc.PortalChange(ctx, carol, carolActor, e.eid, final, 4, remediation.Input{Status: "risk_accepted"}); !errors.As(err, &ie) ||
		ie.Field != "note" {
		t.Errorf("unchanged status without a note = %v", err)
	}

	// A published finding cannot be deleted; after the withdrawal it can, and
	// the portal sees nothing any more.
	d, err = e.findings.Get(ctx, e.peteSc, e.eid, draft)
	must(t, err)
	if err := e.findings.Delete(ctx, e.peteSc, e.pete, e.eid, draft, d.Version); !errors.Is(err, findings.ErrPublished) {
		t.Errorf("delete of a published finding = %v", err)
	}
	_, err = e.svc.Withdraw(ctx, e.peteSc, e.pete, e.eid, v1.ID, "Wrong recipient")
	must(t, err)
	if list, err := svc.PortalList(ctx, carol, e.eid); err != nil || len(list) != 0 {
		t.Errorf("portal list after the withdrawal = %v %+v", err, list)
	}
	if _, err := svc.PortalChange(ctx, carol, carolActor, e.eid, final, 4, fix); !errors.Is(err, remediation.ErrNotFound) {
		t.Errorf("portal change after the withdrawal = %v", err)
	}
	if _, err := svc.Change(ctx, e.peteSc, e.pete, e.eid, final, 4, fix); !errors.Is(err, remediation.ErrNotPublished) {
		t.Errorf("team change after the withdrawal = %v", err)
	}
	must(t, e.findings.Delete(ctx, e.peteSc, e.pete, e.eid, draft, d.Version))

	// Closed: read-only.
	_, err = e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v1.ID)
	must(t, err)
	e.setState(t, lifecycle.Closed)
	if _, err := svc.PortalChange(ctx, carol, carolActor, e.eid, final, 4, fix); !errors.Is(err, remediation.ErrEngagementState) {
		t.Errorf("portal change when closed = %v", err)
	}
	if pf, err := svc.PortalGet(ctx, carol, e.eid, final); err != nil || pf.Writable {
		t.Errorf("closed finding = %v %+v", err, pf)
	}

	// The purge removes the history and the version's findings.
	g, err := e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	must(t, e.lifecycle.Purge(ctx, e.all, e.ada, e.eid, g.Version, "Web app test"))
	for _, table := range []string{"report_version_findings", "finding_remediation_events"} {
		if n := e.count(t, "SELECT COUNT(*) FROM "+table+" WHERE engagement_id = ?", e.eid); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeSuccess); !ok || ev.Details["remediation_events_deleted"] != "3" {
		t.Errorf("purge event = %+v", ev)
	}
}
