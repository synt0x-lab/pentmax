//go:build integration

package reports_test

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/mail/mailtest"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/reports"
)

// portalScope returns the portal scope of a new client user of client cid.
func (e *env) portalScope(t *testing.T, email string, cid id.ID) (policy.PortalScope, audit.Actor) {
	t.Helper()
	uid := e.user(t, email, "Carol "+email, identity.RoleClient)
	sc, ok := policy.PortalScopeFor(identity.Principal{UserID: uid, Role: identity.RoleClient, State: identity.StateFull}, cid)
	if !ok {
		t.Fatal("no portal scope")
	}
	return sc, audit.Actor{UserID: uid, Source: audit.SourceHTTP, ClientIP: "203.0.113.5"}
}

func (e *env) setState(t *testing.T, st lifecycle.State) {
	t.Helper()
	_, err := e.db.ExecContext(t.Context(), "UPDATE engagements SET state = ? WHERE id = ?", string(st), e.eid)
	must(t, err)
}

func readAll(t *testing.T, d *attachments.Download) []byte {
	t.Helper()
	b, err := io.ReadAll(d)
	must(t, err)
	must(t, d.Close())
	return b
}

// TestDelivery publishes a final version to the client's portal, downloads
// it from both surfaces (each download recorded with the user, the surface
// and the SHA-256 before the content is served), withdraws and republishes
// it.
func TestDelivery(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	e.finding(t, "SQL injection", true)

	v1 := e.generate(t, e.pete, e.peteSc, report.Options{})
	v2 := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v1 = e.get(t, v1.ID)
	v1, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version, reports.FinalizeInput{})
	must(t, err)

	var cid id.ID
	must(t, e.db.QueryRowContext(ctx, "SELECT client_id FROM engagements WHERE id = ?", e.eid).Scan(&cid))
	carol, carolActor := e.portalScope(t, "carol@acme.test", cid)
	other, err := clients.New(clients.Options{DB: e.db, Audit: audittest.New(t, e.db, nil, nil)}).Create(ctx, e.all, e.ada,
		clients.ClientInput{Name: "Other Corp"})
	must(t, err)
	stranger, strangerActor := e.portalScope(t, "sam@other.test", other.ID)

	// Not before reporting, not for a version that is not final, not for
	// another team.
	e.setState(t, lifecycle.Scoping)
	if _, err := e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v1.ID); !errors.Is(err, reports.ErrEngagementState) {
		t.Errorf("publish while scoping = %v", err)
	}
	e.setState(t, lifecycle.Reporting)
	if _, err := e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v2.ID); !errors.Is(err, reports.ErrNotFinal) {
		t.Errorf("publish a version that is not final = %v", err)
	}
	if _, err := e.svc.Publish(ctx, e.paulSc, e.paul, e.eid, v1.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign publish = %v", err)
	}
	// Nothing published: the portal lists nothing and serves nothing.
	if list, err := e.svc.PortalList(ctx, carol, e.eid); err != nil || len(list) != 0 {
		t.Errorf("portal list before publication = %v %+v", err, list)
	}
	if _, err := e.svc.PortalOpen(ctx, carol, carolActor, e.eid, v1.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("portal download before publication = %v", err)
	}
	// Delivery asks for the publication.
	g, err := e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	var lwe *lifecycle.WarningsError
	if err := e.lifecycle.Transition(ctx, e.all, e.ada, e.eid, g.Version, lifecycle.TransitionInput{To: "delivered"}); !errors.As(err, &lwe) ||
		strings.Join(lwe.Warnings, ",") != lifecycle.WarnReportNotPublished {
		t.Errorf("delivery before publication = %v", err)
	}

	pub, err := e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v1.ID)
	must(t, err)
	if pub.Published == nil || pub.Published.By.ID != e.pete.UserID || pub.Withdrawn != nil || pub.Version != v1.Version {
		t.Errorf("published = %+v", pub)
	}
	if _, err := e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v1.ID); !errors.Is(err, reports.ErrPublished) {
		t.Errorf("publish twice = %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportPublish, audit.OutcomeSuccess); !ok ||
		ev.Details["report_version_id"] != v1.ID.String() || ev.Details["republished"] != "false" || ev.Details["timeline_event_id"] == "" {
		t.Errorf("publish event = %+v", ev)
	}
	tl, err := e.lifecycle.Timeline(ctx, e.peteSc, e.eid)
	must(t, err)
	if len(tl) == 0 || tl[0].Kind != lifecycle.KindReportPublished || tl[0].Report == nil || tl[0].Report.Number != 1 {
		t.Errorf("timeline = %+v", tl)
	}
	if err := e.lifecycle.Transition(ctx, e.all, e.ada, e.eid, g.Version, lifecycle.TransitionInput{To: "delivered"}); err != nil {
		t.Errorf("delivery after publication = %v", err)
	}

	// The portal lists the published version; another client sees nothing.
	list, err := e.svc.PortalList(ctx, carol, e.eid)
	must(t, err)
	if len(list) != 1 || list[0].ID != v1.ID || !list[0].Latest || !bytes.Equal(list[0].SHA256, v1.PDFSHA256) ||
		list[0].Size != v1.PDFSize || len(list[0].Downloads) != 0 {
		t.Fatalf("portal list = %+v", list)
	}
	if _, err := e.svc.PortalList(ctx, stranger, e.eid); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign portal list = %v", err)
	}
	if _, err := e.svc.PortalOpen(ctx, stranger, strangerActor, e.eid, v1.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign portal download = %v", err)
	}
	if _, err := e.svc.PortalOpen(ctx, carol, carolActor, e.eid, v2.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("portal download of an unpublished version = %v", err)
	}

	// A portal download: recorded with the user, the surface and the hash.
	d, err := e.svc.PortalOpen(ctx, carol, carolActor, e.eid, v1.ID)
	must(t, err)
	if n := e.count(t, "SELECT COUNT(*) FROM report_downloads WHERE report_version_id = ? AND surface = 'portal'", v1.ID); n != 1 {
		t.Errorf("%d portal downloads recorded before the content was read", n)
	}
	pdf := readAll(t, d)
	if sum := sha256.Sum256(pdf); !bytes.Equal(sum[:], v1.PDFSHA256) || d.Filename != "report-v1-en.pdf" || !bytes.Equal(d.SHA256, v1.PDFSHA256) {
		t.Errorf("portal download = %q", d.Filename)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportDownload, audit.OutcomeSuccess); !ok || ev.ActorID != carolActor.UserID ||
		ev.Details["surface"] != reports.SurfacePortal || ev.Details["pdf_sha256"] == "" || ev.Details["download_id"] == "" {
		t.Errorf("download event = %+v", ev)
	}
	// An internal download is recorded too.
	d, err = e.svc.Open(ctx, e.peteSc, e.pete, e.eid, v1.ID)
	must(t, err)
	_ = readAll(t, d)

	downloads, err := e.svc.Downloads(ctx, e.peteSc, e.eid, v1.ID)
	must(t, err)
	if len(downloads) != 2 || downloads[0].Surface != reports.SurfaceInternal || downloads[0].User.ID != e.pete.UserID ||
		downloads[1].Surface != reports.SurfacePortal || downloads[1].User.ID != carolActor.UserID ||
		!bytes.Equal(downloads[1].SHA256, v1.PDFSHA256) {
		t.Errorf("downloads = %+v", downloads)
	}
	if _, err := e.svc.Downloads(ctx, e.paulSc, e.eid, v1.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign downloads = %v", err)
	}
	// The client sees its own people's downloads, not the team's.
	list, err = e.svc.PortalList(ctx, carol, e.eid)
	must(t, err)
	if len(list) != 1 || len(list[0].Downloads) != 1 || list[0].Downloads[0].Name != "Carol carol@acme.test" {
		t.Errorf("portal downloads = %+v", list)
	}

	// Withdrawal: a reason is required; the portal no longer has it.
	var fe *reports.FieldError
	if _, err := e.svc.Withdraw(ctx, e.peteSc, e.pete, e.eid, v1.ID, "  "); !errors.As(err, &fe) || fe.Reason != reports.ReasonRequired {
		t.Errorf("withdraw without a reason = %v", err)
	}
	const reason = "Sent to the wrong contact person"
	w, err := e.svc.Withdraw(ctx, e.peteSc, e.pete, e.eid, v1.ID, reason)
	must(t, err)
	if w.Published != nil || w.Withdrawn == nil || w.Withdrawn.By.ID != e.pete.UserID {
		t.Errorf("withdrawn = %+v", w)
	}
	if _, err := e.svc.Withdraw(ctx, e.peteSc, e.pete, e.eid, v1.ID, reason); !errors.Is(err, reports.ErrNotPublished) {
		t.Errorf("withdraw twice = %v", err)
	}
	if _, err := e.svc.Withdraw(ctx, e.peteSc, e.pete, e.eid, v2.ID, reason); !errors.Is(err, reports.ErrNotPublished) {
		t.Errorf("withdraw a version never published = %v", err)
	}
	if list, err := e.svc.PortalList(ctx, carol, e.eid); err != nil || len(list) != 0 {
		t.Errorf("portal list after withdrawal = %v %+v", err, list)
	}
	if _, err := e.svc.PortalOpen(ctx, carol, carolActor, e.eid, v1.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("portal download after withdrawal = %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportWithdraw, audit.OutcomeSuccess); !ok || ev.Details["reason_mac"] == "" ||
		strings.Contains(strings.Join(mapValues(ev.Details), " "), "wrong contact") {
		t.Errorf("withdraw event = %+v", ev)
	}
	tl, err = e.lifecycle.Timeline(ctx, e.peteSc, e.eid)
	must(t, err)
	if len(tl) == 0 || tl[0].Kind != lifecycle.KindReportWithdrawn || tl[0].Reason != reason || tl[0].Report == nil {
		t.Errorf("timeline = %+v", tl)
	}
	// The record of earlier downloads stays.
	if n := e.count(t, "SELECT COUNT(*) FROM report_downloads WHERE report_version_id = ?", v1.ID); n != 2 {
		t.Errorf("%d downloads after the withdrawal", n)
	}

	// Published again; a closed or cancelled engagement can still withdraw,
	// not publish.
	again, err := e.svc.Publish(ctx, e.all, e.ada, e.eid, v1.ID)
	must(t, err)
	if again.Published == nil || again.Published.By.ID != e.ada.UserID || again.Withdrawn != nil {
		t.Errorf("republished = %+v", again)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportPublish, audit.OutcomeSuccess); !ok || ev.Details["republished"] != "true" {
		t.Errorf("republish event = %+v", ev)
	}
	e.setState(t, lifecycle.Closed)
	if _, err := e.svc.Withdraw(ctx, e.all, e.ada, e.eid, v1.ID, reason); err != nil {
		t.Errorf("withdraw in a closed engagement = %v", err)
	}
	for _, st := range []lifecycle.State{lifecycle.Closed, lifecycle.Cancelled} {
		e.setState(t, st)
		if _, err := e.svc.Publish(ctx, e.all, e.ada, e.eid, v1.ID); !errors.Is(err, lifecycle.ErrFrozen) {
			t.Errorf("publish in a %s engagement = %v", st, err)
		}
	}

	// The purge removes publications and downloads.
	g, err = e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	must(t, e.lifecycle.Purge(ctx, e.all, e.ada, e.eid, g.Version, "Web app test"))
	for _, table := range []string{"report_publications", "report_downloads", "report_versions"} {
		if n := e.count(t, "SELECT COUNT(*) FROM "+table+" WHERE engagement_id = ?", e.eid); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeSuccess); !ok ||
		ev.Details["report_downloads_deleted"] != "2" || ev.Details["report_publications_deleted"] != "1" {
		t.Errorf("purge event = %+v", ev)
	}
}

// TestDeliveryRefusesMismatchingPDF serves nothing, and records nothing,
// when the PDF's stored SHA-256 differs from the version's.
func TestDeliveryRefusesMismatchingPDF(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	v := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	// The version is not final, so its row can still be changed.
	_, err := e.db.ExecContext(ctx, "UPDATE report_versions SET pdf_sha256 = UNHEX(SHA2('other', 256)) WHERE id = ?", v.ID)
	must(t, err)
	if _, err := e.svc.Open(ctx, e.peteSc, e.pete, e.eid, v.ID); !errors.Is(err, attachments.ErrUnavailable) {
		t.Errorf("download of a mismatching PDF = %v", err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM report_downloads WHERE report_version_id = ?", v.ID); n != 0 {
		t.Errorf("%d downloads recorded", n)
	}
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// Publishing tells the client's active portal users, with a link to the
// engagement in the portal and nothing else.
func TestPublishNotifiesPortalUsers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	outbox := &mailtest.Outbox{}
	mailer := mailtest.New(t, e.db, outbox)
	opts := e.opts
	opts.Mail = mailer
	svc := reports.New(opts)
	e.finding(t, "SQL injection", true)
	v1 := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v1 = e.get(t, v1.ID)
	v1, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version, reports.FinalizeInput{})
	must(t, err)

	var cid id.ID
	must(t, e.db.QueryRowContext(ctx, "SELECT client_id FROM engagements WHERE id = ?", e.eid).Scan(&cid))
	q := store.New(e.db)
	link := func(email string, client id.ID) id.ID {
		uid := e.user(t, email, "C", identity.RoleClient)
		kid, _ := id.New()
		must(t, q.CreateContact(ctx, store.CreateContactParams{
			ID: kid, ClientID: client, Name: "C", Email: sql.NullString{String: email, Valid: true},
		}))
		n, err := q.LinkContactUser(ctx, store.LinkContactUserParams{UserID: id.NullID{ID: uid, Valid: true}, ID: kid})
		must(t, err)
		if n != 1 {
			t.Fatal("contact not linked")
		}
		return uid
	}
	link("carol@acme.test", cid)
	gone := link("gone@acme.test", cid)
	_, err = e.db.ExecContext(ctx, "UPDATE users SET deactivated_at = NOW(6) WHERE id = ?", gone)
	must(t, err)
	other, err := clients.New(clients.Options{DB: e.db, Audit: audittest.New(t, e.db, nil, nil)}).Create(ctx, e.all, e.ada,
		clients.ClientInput{Name: "Other Corp"})
	must(t, err)
	link("sam@other.test", other.ID)

	e.setState(t, lifecycle.Reporting)
	_, err = svc.Publish(ctx, e.peteSc, e.pete, e.eid, v1.ID)
	must(t, err)
	mailtest.Drain(t, e.db, map[string]jobs.Handler{mail.JobKind: mailer.Send})
	msgs := outbox.Messages()
	if len(msgs) != 1 || msgs[0].To != "carol@acme.test" {
		t.Fatalf("messages = %+v", msgs)
	}
	if msgs[0].Link() != mailtest.PortalOrigin+"/portal/engagements/"+e.eid.String() {
		t.Fatalf("link = %q", msgs[0].Link())
	}
	for _, leak := range []string{"ACME", "Web app test", "SQL injection"} {
		if strings.Contains(msgs[0].Raw, leak) {
			t.Fatalf("message contains %q", leak)
		}
	}
}

// TestRenderCompletesAfterClosure: a version requested before the
// engagement was closed still gets its documents; a new one cannot be
// requested, finalized or deleted any more.
func TestRenderCompletesAfterClosure(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	e.finding(t, "SQL injection", true)
	v := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.setState(t, lifecycle.Closed)
	e.runJobs(t)
	if v = e.get(t, v.ID); v.Status != reports.StatusReady {
		t.Fatalf("version requested before the closure = %s", v.Status)
	}
	if _, err := e.svc.Generate(ctx, e.peteSc, e.pete, e.eid, reports.GenerateInput{TemplateVersionID: v.Template.VersionID}); !errors.Is(err, lifecycle.ErrFrozen) {
		t.Errorf("generate after the closure = %v", err)
	}
	if _, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v.ID, v.Version, reports.FinalizeInput{}); !errors.Is(err, lifecycle.ErrFrozen) {
		t.Errorf("finalize after the closure = %v", err)
	}
	if err := e.svc.Delete(ctx, e.all, e.ada, e.eid, v.ID); !errors.Is(err, lifecycle.ErrFrozen) {
		t.Errorf("delete after the closure = %v", err)
	}
}
