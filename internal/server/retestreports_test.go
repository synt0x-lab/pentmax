package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/reports"
)

// fakeRetestReports records the generation request.
type fakeRetestReports struct {
	noReports
	got reports.GenerateInput
	err error
}

func (f *fakeRetestReports) Generate(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, in reports.GenerateInput) (reports.Version, error) {
	f.got = in
	v := reports.Version{
		ID: scopedItem, Number: 4, Kind: report.KindRetest, Status: reports.StatusPending, Version: 1,
		Retest:   &reports.RetestRef{ID: scopedOwn, Number: 2},
		Original: &reports.OriginalRef{ID: scopedItem, Number: 3, PDFSHA256: []byte{0xab, 0xcd}},
		Warnings: []string{},
		// A zero id.ID does not serialize.
		Template: reports.TemplateRef{VersionID: scopedItem, Name: "retest", Number: 1}, RequestedBy: reports.Ref{ID: testUserID, Name: "A"},
	}
	return v, f.err
}

func TestGenerateRetestReport(t *testing.T) {
	t.Parallel()
	fake := newFakeAuth()
	fake.sessions[tokenAdminFresh] = identity.Principal{
		UserID: testUserID, Email: "admin@example.test", Role: identity.RoleAdmin, State: identity.StateFull,
		AuthenticatedAt: usersNow, HasMFA: true,
	}
	fr := &fakeRetestReports{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Reports: fr, SPA: testSPA(), Now: func() time.Time { return usersNow },
	})
	e := &authEnv{h: s.Handler(), fake: fake, srv: s}
	path := "/api/internal/engagements/" + scopedOwn.String() + "/reports"
	body := `{"template_version_id":"` + scopedItem.String() + `","retest":{"retest_id":"` + scopedOwn.String() +
		`","original_report_version_id":"` + scopedItem.String() + `"}}`

	rec := e.do(t, http.MethodPost, path, body, withCookie(tokenAdminFresh))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("generate = %d %s", rec.Code, rec.Body)
	}
	if fr.got.Retest == nil || fr.got.Retest.RetestID != scopedOwn || fr.got.Retest.OriginalID != scopedItem {
		t.Errorf("retest input = %+v", fr.got.Retest)
	}
	if fr.got.Options.FinalFindingsOnly {
		t.Error("a retest report keeps its round's findings by default")
	}
	var v internalapi.ReportVersion
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Kind != internalapi.ReportKindRetest || v.Retest == nil || v.Retest.Number != 2 ||
		v.Original == nil || v.Original.Number != 3 || v.Original.PdfSha256 != "abcd" {
		t.Errorf("response = %s", rec.Body)
	}

	// A report request has no retest input, and leaves out the findings
	// that are not final unless it asks for them.
	rec = e.do(t, http.MethodPost, path, `{"template_version_id":"`+scopedItem.String()+`"}`, withCookie(tokenAdminFresh))
	if rec.Code != http.StatusAccepted || fr.got.Retest != nil || !fr.got.Options.FinalFindingsOnly || fr.got.Options.IncludeCWE {
		t.Errorf("report = %d, retest input %+v, options %+v", rec.Code, fr.got.Retest, fr.got.Options)
	}
	rec = e.do(t, http.MethodPost, path, `{"template_version_id":"`+scopedItem.String()+`","final_findings_only":false,"include_cwe":true}`,
		withCookie(tokenAdminFresh))
	if rec.Code != http.StatusAccepted || fr.got.Options.FinalFindingsOnly || !fr.got.Options.IncludeCWE {
		t.Errorf("report with drafts = %d, options %+v", rec.Code, fr.got.Options)
	}

	fr.err = &reports.FieldError{Field: "original_report_version_id", Reason: reports.ReasonFindingsNotInOriginal}
	rec = e.do(t, http.MethodPost, path, body, withCookie(tokenAdminFresh))
	if p := problemOf(t, rec); rec.Code != http.StatusBadRequest || p.Code != codeInvalidField ||
		p.Field != "original_report_version_id" || p.Reason != reports.ReasonFindingsNotInOriginal {
		t.Errorf("field error = %d %s", rec.Code, rec.Body)
	}
}

// TestReportAcknowledgeLimitCoversEveryWarning keeps the acknowledgement
// limit and the spec's warning enum in step with the service's codes: the
// limit was once three while five codes existed.
func TestReportAcknowledgeLimitCoversEveryWarning(t *testing.T) {
	t.Parallel()
	if maxReportAcknowledge != len(reports.AllWarnings) {
		t.Errorf("maxReportAcknowledge = %d, but there are %d warning codes", maxReportAcknowledge, len(reports.AllWarnings))
	}
	spec := []string{
		string(internalapi.ReportAssetsOutOfScope), string(internalapi.ReportCatalogFallback), string(internalapi.ReportCvssStale),
		string(internalapi.ReportFindingsNotFinal), string(internalapi.ReportOriginalSuperseded), string(internalapi.ReportTranslationNeeded),
	}
	if !slices.Equal(spec, reports.AllWarnings) {
		t.Errorf("spec enum %v, service codes %v", spec, reports.AllWarnings)
	}
}
