//go:build integration

package reports_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/docx"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/reports"
	"github.com/synt0x-lab/pentmax/internal/templates"
)

// docxRenderer renders PDFs with pdf and answers every DOCX bundle with
// err.
type docxRenderer struct {
	pdf templates.Renderer
	err error
}

func (d docxRenderer) Render(ctx context.Context, b render.Bundle, o render.Params, dst io.Writer) (render.Result, error) {
	if b.Format == render.FormatDOCX {
		return render.Result{}, d.err
	}
	return d.pdf.Render(ctx, b, o, dst)
}

func (e *env) generateDOCX(t *testing.T) reports.Version {
	t.Helper()
	v, err := e.svc.Generate(t.Context(), e.peteSc, e.pete, e.eid, reports.GenerateInput{TemplateVersionID: e.tv.ID, DOCX: true})
	must(t, err)
	if !v.DOCX {
		t.Fatal("the version does not record the DOCX request")
	}
	return v
}

// TestDOCX is the acceptance test on the real stack: a
// version asked for with a DOCX gets one from the same data, rendered by
// the pinned Pandoc, checked, dated as of generated_at, stored with the
// PDF, reproducible, downloadable with a record of its format, and deleted
// with its version.
func TestDOCX(t *testing.T) {
	t.Parallel()
	rendertest.Pandoc(t)
	at := time.Date(2026, 11, 26, 9, 15, 0, 0, time.UTC)
	e := newEnv(t, rendertest.Client(t, 64<<20), func() time.Time { return at })
	ctx := t.Context()
	_, err := e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 0, "Overall the *application* is sound. <w:p/> {=openxml}")
	must(t, err)
	e.finding(t, "SQL injection", true)

	pdfOnly := e.generate(t, e.pete, e.peteSc, report.Options{})
	a, b := e.generateDOCX(t), e.generateDOCX(t)
	e.runJobs(t)
	pdfOnly, a, b = e.get(t, pdfOnly.ID), e.get(t, a.ID), e.get(t, b.ID)
	for _, v := range []reports.Version{a, b} {
		if v.Status != reports.StatusReady || len(v.DOCXSHA256) != sha256.Size || v.DOCXSize == 0 {
			t.Fatalf("version %d: %s %s %s", v.Number, v.Status, v.ErrorCode, v.Diagnostics)
		}
	}
	// One data hash for the PDF and the DOCX; the same DOCX each time.
	if !bytes.Equal(a.DataSHA256, pdfOnly.DataSHA256) || !bytes.Equal(a.PDFSHA256, pdfOnly.PDFSHA256) ||
		!bytes.Equal(a.DOCXSHA256, b.DOCXSHA256) {
		t.Errorf("data %x / %x, pdf %x / %x, docx %x / %x", a.DataSHA256, pdfOnly.DataSHA256, a.PDFSHA256, pdfOnly.PDFSHA256,
			a.DOCXSHA256, b.DOCXSHA256)
	}
	if len(pdfOnly.DOCXSHA256) != 0 || pdfOnly.DOCX {
		t.Errorf("a version without a DOCX: %+v", pdfOnly)
	}
	if _, err := e.svc.OpenDOCX(ctx, e.peteSc, e.pete, e.eid, pdfOnly.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("the DOCX of a version without one: %v", err)
	}
	if _, err := e.svc.OpenDOCX(ctx, e.paulSc, e.paul, e.eid, a.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("the DOCX outside the scope: %v", err)
	}
	// The render event of a version with a DOCX names it.
	var withDOCX int
	for _, ev := range audittest.Events(t, e.db) {
		if ev.Action == audit.ActionReportRender && ev.Details["report_version_id"] == a.ID.String() &&
			ev.Details["docx_sha256"] == hex.EncodeToString(a.DOCXSHA256) && ev.Details["docx_file_id"] != "" {
			withDOCX++
		}
	}
	if withDOCX != 1 {
		t.Errorf("%d render events name the DOCX of version %d", withDOCX, a.Number)
	}

	d, err := e.svc.OpenDOCX(ctx, e.peteSc, e.pete, e.eid, a.ID)
	must(t, err)
	content, err := io.ReadAll(d)
	must(t, err)
	_ = d.Close()
	sum := sha256.Sum256(content)
	if !bytes.Equal(sum[:], a.DOCXSHA256) || d.Filename != reports.DOCXFileName("report", a.Number, "en") ||
		d.ContentType != render.ContentTypeDOCX {
		t.Errorf("download %q %q %x", d.Filename, d.ContentType, sum)
	}
	if err := docx.Check(content, docx.Output); err != nil {
		t.Errorf("the stored DOCX fails the output check: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	must(t, err)
	core, doc := readPart(t, zr, "docProps/core.xml"), readPart(t, zr, "word/document.xml")
	if !strings.Contains(core, "2026-11-26T09:15:00Z") {
		t.Errorf("core properties are not dated as of generated_at: %s", core)
	}
	// Markup in the summary is text: no raw OpenXML got through.
	if !strings.Contains(doc, "&lt;w:p/&gt; {=openxml}") || !strings.Contains(doc, "SQL injection") {
		t.Error("the DOCX lacks the summary as text or the finding")
	}

	downloads, err := e.svc.Downloads(ctx, e.all, e.eid, a.ID)
	must(t, err)
	if len(downloads) != 1 || downloads[0].Format != reports.FormatDOCX || !bytes.Equal(downloads[0].SHA256, a.DOCXSHA256) {
		t.Errorf("downloads = %+v", downloads)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionReportDownload, audit.OutcomeSuccess)
	if !ok || ev.Details["format"] != "docx" || ev.Details["docx_sha256"] != hex.EncodeToString(a.DOCXSHA256) {
		t.Errorf("download event = %+v", ev.Details)
	}

	// Deleting a version deletes its PDF and DOCX.
	if n := e.count(t, "SELECT COUNT(*) FROM attachments WHERE engagement_id = ? AND purpose = 'report_docx'", e.eid); n != 2 {
		t.Errorf("%d DOCX files, want 2", n)
	}
	must(t, e.svc.Delete(ctx, e.peteSc, e.pete, e.eid, b.ID))
	if n := e.count(t, "SELECT COUNT(*) FROM attachments WHERE engagement_id = ? AND purpose IN ('report', 'report_docx')", e.eid); n != 3 {
		t.Errorf("%d report files after deleting one version, want 3 (one PDF, one PDF with its DOCX)", n)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportDelete, audit.OutcomeSuccess); !ok || ev.Details["docx_file_id"] == "" {
		t.Errorf("delete event = %+v", ev.Details)
	}
}

func readPart(t *testing.T, zr *zip.Reader, name string) string {
	t.Helper()
	f, err := zr.Open(name)
	must(t, err)
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	must(t, err)
	return string(b)
}

// TestDOCXFailures: a renderer without Pandoc fails the version with
// unsupported, and a DOCX that fails the output check with docx_invalid;
// neither stores a PDF.
func TestDOCXFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		renderer templates.Renderer
		code     string
	}{
		{"unsupported", docxRenderer{pdf: &fakeRenderer{}, err: &render.Error{Code: render.CodeUnsupported}}, render.CodeUnsupported},
		// The fake renders a stand-in PDF for the DOCX too: not a DOCX.
		{"invalid", &fakeRenderer{}, reports.CodeDOCXInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, tc.renderer, nil)
			e.finding(t, "SQL injection", true)
			v := e.generateDOCX(t)
			e.runJobs(t)
			if v = e.get(t, v.ID); v.Status != reports.StatusFailed || v.ErrorCode != tc.code || len(v.PDFSHA256) != 0 {
				t.Errorf("version = %s %s %q", v.Status, v.ErrorCode, v.Diagnostics)
			}
			if n := e.count(t, "SELECT COUNT(*) FROM attachments WHERE engagement_id = ?", e.eid); n != 0 {
				t.Errorf("%d files stored", n)
			}
		})
	}
}
