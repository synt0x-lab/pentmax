//go:build integration

package reports_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"image"
	"image/color"
	"image/png"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/report/pdftext"
	"github.com/synt0x-lab/pentmax/internal/reports"
	"github.com/synt0x-lab/pentmax/internal/retest"
	"github.com/synt0x-lab/pentmax/internal/templates"
)

// retestTemplate returns the built-in retest template's version.
func (e *env) retestTemplate(t *testing.T) templates.Version {
	t.Helper()
	list, err := e.templates.List(t.Context())
	must(t, err)
	for _, tpl := range list {
		if tpl.Builtin && tpl.Name == "retest" {
			return tpl.Versions[0]
		}
	}
	t.Fatal("the built-in retest template is not installed")
	return templates.Version{}
}

// final renders, finalizes and returns a report version of the default
// template.
func (e *env) final(t *testing.T) reports.Version {
	t.Helper()
	v := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v = e.get(t, v.ID)
	if v.Status != reports.StatusReady {
		t.Fatalf("version %d: %s %s %s", v.Number, v.Status, v.ErrorCode, v.Diagnostics)
	}
	v, err := e.svc.Finalize(t.Context(), e.all, e.ada, e.eid, v.ID, v.Version, reports.FinalizeInput{})
	must(t, err)
	return v
}

func testImage(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 40, 30))
	for y := range 30 {
		for x := range 40 {
			img.Set(x, y, color.NRGBA{R: uint8(x * 6), G: uint8(y * 8), B: 90, A: 255})
		}
	}
	var b bytes.Buffer
	must(t, png.Encode(&b, img))
	return b.Bytes()
}

// TestRetestReport is the acceptance test: a retest
// report of a completed round refers to a final report version that contains
// every finding of the round, and shows that version's SHA-256, rendered by
// the pinned Typst. It also checks the refusals, the warning about a newer
// report, that a retest report publishes no findings, the portal's view,
// reproducibility and the purge.
func TestRetestReport(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	e := newEnv(t, rendertest.Client(t, 64<<20), func() time.Time { return at })
	ctx := t.Context()
	rec := audittest.New(t, e.db, nil, nil)
	rt := retest.New(retest.Options{DB: e.db, Audit: rec, Keys: audittest.Keyring(t)})
	rtv := e.retestTemplate(t)
	if rtv.Kind != report.KindRetest || e.tv.Kind != report.KindReport {
		t.Fatalf("template kinds %q and %q", rtv.Kind, e.tv.Kind)
	}

	// v1 knows only the first finding; v2 both, and is published.
	sqli := e.finding(t, "SQL injection", true)
	v1 := e.final(t)
	xss := e.finding(t, "Stored XSS #eval(\"1+1\")", true)
	v2 := e.final(t)
	e.setState(t, lifecycle.Reporting)
	_, err := e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v2.ID)
	must(t, err)

	// A round with a result for each finding, one with an image.
	e.setState(t, lifecycle.Remediation)
	r, err := rt.Create(ctx, e.peteSc, e.pete, e.eid, retest.Input{FindingIDs: []id.ID{sqli, xss}})
	must(t, err)
	var we *lifecycle.WarningsError
	if _, err := rt.Start(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version, retest.StartInput{}); !errors.As(err, &we) {
		t.Fatalf("start = %v", err)
	}
	r, err = rt.Start(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version, retest.StartInput{Acknowledge: we.Warnings, Reason: "OK by phone."})
	must(t, err)

	input := func(o report.Options, tv, rid, original id.ID) reports.GenerateInput {
		return reports.GenerateInput{TemplateVersionID: tv, Options: o, Retest: &reports.RetestInput{RetestID: rid, OriginalID: original}}
	}
	var fe *reports.FieldError
	// A round in progress has no report yet.
	if _, err := e.svc.Generate(ctx, e.peteSc, e.pete, e.eid, input(report.Options{}, rtv.ID, r.ID, v2.ID)); !errors.As(err, &fe) ||
		fe.Field != "retest_id" || fe.Reason != reports.ReasonRetestNotCompleted {
		t.Errorf("round in progress = %v", err)
	}

	img := testImage(t)
	ev, err := e.files.UploadRetestEvidence(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, "after.png", int64(len(img)), bytes.NewReader(img))
	must(t, err)
	fv := map[id.ID]uint32{}
	for _, f := range r.Findings {
		fv[f.ID] = f.Version
	}
	_, err = rt.SetResult(ctx, e.peteSc, e.pete, e.eid, r.ID, sqli, fv[sqli], retest.ResultInput{
		Result: "resolved", Note: "Parameterized now. ![after the fix](evidence:" + strconv.Itoa(ev.Number) + ") #panic(\"x\")",
	})
	must(t, err)
	_, err = rt.SetResult(ctx, e.peteSc, e.pete, e.eid, r.ID, xss, fv[xss], retest.ResultInput{Result: "not_resolved", Note: "Still <script>."})
	must(t, err)
	r, err = rt.Get(ctx, e.peteSc, e.eid, r.ID)
	must(t, err)
	r, err = rt.Complete(ctx, e.peteSc, e.pete, e.eid, r.ID, r.Version)
	must(t, err)

	// Refusals.
	draft := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	for name, c := range map[string]struct {
		in            reports.GenerateInput
		field, reason string
	}{
		"report template":        {input(report.Options{}, e.tv.ID, r.ID, v2.ID), "template_version_id", reports.ReasonKindMismatch},
		"retest template only":   {reports.GenerateInput{TemplateVersionID: rtv.ID}, "template_version_id", reports.ReasonKindMismatch},
		"options":                {input(report.Options{IncludeAuthorizations: true}, rtv.ID, r.ID, v2.ID), "options", reports.ReasonNotForRetest},
		"option CWE":             {input(report.Options{IncludeCWE: true}, rtv.ID, r.ID, v2.ID), "options", reports.ReasonNotForRetest},
		"unknown round":          {input(report.Options{}, rtv.ID, v2.ID, v2.ID), "retest_id", reports.ReasonUnknownRetest},
		"draft original":         {input(report.Options{}, rtv.ID, r.ID, draft.ID), "original_report_version_id", reports.ReasonNotFinalReport},
		"unknown original":       {input(report.Options{}, rtv.ID, r.ID, r.ID), "original_report_version_id", reports.ReasonNotFinalReport},
		"original lacks finding": {input(report.Options{}, rtv.ID, r.ID, v1.ID), "original_report_version_id", reports.ReasonFindingsNotInOriginal},
	} {
		if _, err := e.svc.Generate(ctx, e.peteSc, e.pete, e.eid, c.in); !errors.As(err, &fe) || fe.Field != c.field || fe.Reason != c.reason {
			t.Errorf("%s = %v, want %s %s", name, err, c.field, c.reason)
		}
	}
	if _, err := e.svc.Generate(ctx, e.paulSc, e.paul, e.eid, input(report.Options{}, rtv.ID, r.ID, v2.ID)); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign team = %v", err)
	}

	// The retest report, twice: the same input gives the same bytes.
	a, err := e.svc.Generate(ctx, e.peteSc, e.pete, e.eid, input(report.Options{}, rtv.ID, r.ID, v2.ID))
	must(t, err)
	b, err := e.svc.Generate(ctx, e.peteSc, e.pete, e.eid, input(report.Options{}, rtv.ID, r.ID, v2.ID))
	must(t, err)
	e.runJobs(t)
	a, b = e.get(t, a.ID), e.get(t, b.ID)
	if a.Status != reports.StatusReady {
		t.Fatalf("retest report: %s %s %s", a.Status, a.ErrorCode, a.Diagnostics)
	}
	if !bytes.Equal(a.DataSHA256, b.DataSHA256) || !bytes.Equal(a.PDFSHA256, b.PDFSHA256) {
		t.Errorf("same input, different output: data %x / %x, pdf %x / %x", a.DataSHA256, b.DataSHA256, a.PDFSHA256, b.PDFSHA256)
	}
	if a.Kind != report.KindRetest || a.Retest == nil || a.Retest.ID != r.ID || a.Retest.Number != r.Number ||
		a.Original == nil || a.Original.ID != v2.ID || a.Original.Number != v2.Number || !bytes.Equal(a.Original.PDFSHA256, v2.PDFSHA256) ||
		a.Findings == nil || *a.Findings != 2 || len(a.Warnings) != 0 {
		t.Errorf("retest report = %+v", a)
	}

	// The acceptance criterion: the PDF names the original by number and
	// SHA-256; the results and the note are text.
	d, err := e.svc.Open(ctx, e.peteSc, e.pete, e.eid, a.ID)
	must(t, err)
	if d.Filename != "retest-report-v"+strconv.Itoa(a.Number)+"-en.pdf" {
		t.Errorf("file name = %q", d.Filename)
	}
	text, err := pdftext.Text(readAll(t, d))
	must(t, err)
	flat := strings.Join(strings.Fields(text), "")
	for _, want := range []string{
		hex.EncodeToString(v2.PDFSHA256), hex.EncodeToString(v2.DataSHA256), "Version" + strconv.Itoa(v2.Number), "SQLinjection",
		`StoredXSS#eval("1+1")`, "Resolved", "Notresolved", `#panic("x")`, "Still<script>.",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("the PDF does not show %q", want)
		}
	}
	if t.Failed() {
		t.Logf("PDF text:\n%s", text)
	}
	// The data holds the same reference.
	snap, err := report.NewBuilder(e.db).RetestSnapshot(ctx, e.peteSc, e.eid, r.ID, v2.ID, at)
	must(t, err)
	if snap.Retest.Original.PDFSHA256 != hex.EncodeToString(v2.PDFSHA256) || snap.Retest.Original.Number != v2.Number ||
		len(snap.Retest.Results) != 2 || snap.Retest.Results[0].Evidence[0].Image == nil || snap.Retest.Summary.Resolved != 1 {
		t.Errorf("retest data = %+v", snap.Retest)
	}

	// A retest report publishes no findings (the portal's remediation view).
	if n := e.count(t, "SELECT COUNT(*) FROM report_version_findings WHERE report_version_id = ?", a.ID); n != 0 {
		t.Errorf("the retest report recorded %d findings", n)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportGenerate, audit.OutcomeSuccess); !ok || ev.Details["kind"] != report.KindRetest ||
		ev.Details["retest_id"] != r.ID.String() || ev.Details["original_report_version_id"] != v2.ID.String() {
		t.Errorf("generate event = %+v", ev)
	}

	// A newer final report supersedes the original: finalizing warns.
	v3 := e.final(t)
	a = e.get(t, a.ID)
	if !slices.Equal(a.Warnings, []string{reports.WarnOriginalSuperseded}) {
		t.Errorf("warnings = %v", a.Warnings)
	}
	var rwe *reports.WarningsError
	if _, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, a.ID, a.Version, reports.FinalizeInput{}); !errors.As(err, &rwe) {
		t.Errorf("finalize without acknowledgement = %v", err)
	}
	a, err = e.svc.Finalize(ctx, e.all, e.ada, e.eid, a.ID, a.Version, reports.FinalizeInput{
		Acknowledge: []string{reports.WarnOriginalSuperseded}, Reason: "The client asked for the results against v2.",
	})
	must(t, err)

	// The original must be published while the retest report is: not
	// before it, and it cannot be withdrawn under it.
	_, err = e.svc.Withdraw(ctx, e.peteSc, e.pete, e.eid, v2.ID, "Wrong attachment.")
	must(t, err)
	if _, err := e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, a.ID); !errors.Is(err, reports.ErrOriginalNotPublished) {
		t.Errorf("publication with a withdrawn original = %v", err)
	}
	_, err = e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, v2.ID)
	must(t, err)

	// The portal lists it with its round and the original's hash.
	_, err = e.svc.Publish(ctx, e.peteSc, e.pete, e.eid, a.ID)
	must(t, err)
	var rpe *reports.RetestReportsPublishedError
	if _, err := e.svc.Withdraw(ctx, e.peteSc, e.pete, e.eid, v2.ID, "Again."); !errors.As(err, &rpe) || rpe.Count != 1 {
		t.Errorf("withdrawal of a referenced original = %v", err)
	}
	var cid id.ID
	must(t, e.db.QueryRowContext(ctx, "SELECT client_id FROM engagements WHERE id = ?", e.eid).Scan(&cid))
	carol, _ := e.portalScope(t, "carol@acme.test", cid)
	list, err := e.svc.PortalList(ctx, carol, e.eid)
	must(t, err)
	if len(list) != 2 || list[0].Kind != report.KindRetest || list[0].RetestNumber != r.Number || list[0].OriginalNumber != v2.Number ||
		!bytes.Equal(list[0].OriginalSHA256, v2.PDFSHA256) || !list[0].Latest || list[1].Kind != report.KindReport || !list[1].Latest {
		t.Errorf("portal list = %+v", list)
	}
	_ = v3

	// The purge removes the retest reports before the reports and rounds.
	e.setState(t, lifecycle.Closed)
	g, err := e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	must(t, e.lifecycle.Purge(ctx, e.all, e.ada, e.eid, g.Version, "Web app test"))
	for _, table := range []string{"report_versions", "retests"} {
		if n := e.count(t, "SELECT COUNT(*) FROM "+table+" WHERE engagement_id = ?", e.eid); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
}
