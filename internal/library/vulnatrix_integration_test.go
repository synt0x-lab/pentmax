//go:build integration

package library_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/vulnatrix"
)

const vulnatrixRelease = "../vulnatrix/testdata/v0.1.0/"

func releaseFiles(t *testing.T) vulnatrix.Files {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(vulnatrixRelease + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return vulnatrix.Files{Dataset: read(vulnatrix.DatasetFile), Schema: read(vulnatrix.SchemaFile), Checksums: read(vulnatrix.ChecksumsFile)}
}

type rawFinding = map[string]any

// laterRelease makes a release of the first findings of v0.1.0, changed, with
// checksums that fit.
func laterRelease(t *testing.T, version string, count int, change func(f []rawFinding)) vulnatrix.Files {
	t.Helper()
	f := releaseFiles(t)
	var d map[string]any
	if err := json.Unmarshal(f.Dataset, &d); err != nil {
		t.Fatal(err)
	}
	var list []rawFinding
	for _, e := range d["findings"].([]any)[:count] {
		list = append(list, e.(map[string]any))
	}
	if change != nil {
		change(list)
	}
	d["datasetVersion"], d["findings"] = version, list
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	f.Dataset = b
	f.Checksums = fmt.Appendf(nil, "%x  %s\n%x  %s\n", sha256.Sum256(b), vulnatrix.DatasetFile, sha256.Sum256(f.Schema), vulnatrix.SchemaFile)
	return f
}

func (e *env) preview(t *testing.T, f vulnatrix.Files) library.VulnatrixPreview {
	t.Helper()
	p, err := e.svc.PreviewVulnatrix(t.Context(), e.ada, f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var statusAction = map[library.VulnatrixStatus]library.VulnatrixAction{
	library.VulnatrixNew: library.ActionCreate, library.VulnatrixChanged: library.ActionUpdate,
	library.VulnatrixLocalEdit: library.ActionOverwrite, library.VulnatrixRetire: library.ActionRetire,
}

// decide chooses every item of the preview that has one of the statuses.
func decide(p library.VulnatrixPreview, statuses ...library.VulnatrixStatus) []library.VulnatrixDecision {
	var out []library.VulnatrixDecision
	for _, it := range p.Items {
		if !slices.Contains(statuses, it.Status) {
			continue
		}
		d := library.VulnatrixDecision{ID: it.ID, Action: statusAction[it.Status]}
		if it.Template != nil {
			d.TemplateVersion = it.Template.Version
		} else {
			d.Severity = "medium"
		}
		out = append(out, d)
	}
	return out
}

func (e *env) importRelease(t *testing.T, f vulnatrix.Files, statuses ...library.VulnatrixStatus) library.VulnatrixResult {
	t.Helper()
	res, err := e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: f, Decisions: decide(e.preview(t, f), statuses...)})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (e *env) importedTemplate(t *testing.T, vid string) library.Template {
	t.Helper()
	list, err := e.svc.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.VulnatrixID == vid {
			tpl, err := e.svc.Get(t.Context(), e.ada.UserID, s.ID)
			if err != nil {
				t.Fatal(err)
			}
			return tpl
		}
	}
	t.Fatalf("no template for %s", vid)
	return library.Template{}
}

func (e *env) count(t *testing.T) int {
	t.Helper()
	list, err := e.svc.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

func statusOf(t *testing.T, p library.VulnatrixPreview, vid string) library.VulnatrixItem {
	t.Helper()
	for _, it := range p.Items {
		if it.ID == vid {
			return it
		}
	}
	t.Fatalf("%s is not in the preview", vid)
	return library.VulnatrixItem{}
}

func (e *env) auditDetails(t *testing.T, action string) []map[string]string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), "SELECT details FROM audit_events WHERE action = ? ORDER BY seq", action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]string
	for rows.Next() {
		var b []byte
		var m map[string]string
		if err := rows.Scan(&b); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// The published v0.1.0 as an admin gets it.
func TestVulnatrixImportRelease(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := releaseFiles(t)

	p := e.preview(t, f)
	if len(p.Items) != 56 || !strings.Contains(p.VerifyCommand, "release.yml@refs/tags/v0.1.0 ") || p.Release.CWEVersionDiffers() {
		t.Fatalf("%d items, command %q", len(p.Items), p.VerifyCommand)
	}
	for _, it := range p.Items {
		if it.Status != library.VulnatrixNew || it.Template != nil || len(it.Changes) != 0 {
			t.Errorf("%s = %s %v", it.ID, it.Status, it.Changes)
		}
	}
	if e.count(t) != 0 {
		t.Error("the preview stored templates")
	}

	res, err := e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{
		Files: f, SignatureConfirmed: true, Decisions: decide(p, library.VulnatrixNew),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res != (library.VulnatrixResult{Created: 56}) {
		t.Errorf("result = %+v", res)
	}
	list, err := e.svc.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var warned []string
	for _, s := range list {
		if s.CWE == nil || s.VulnatrixID == "" || s.Severity != findings.SeverityMedium || s.CVSS != nil || s.Version != 1 || s.SourceLocale != "en" {
			t.Errorf("template %+v", s)
			continue
		}
		if len(s.CWE.Warnings) > 0 {
			warned = append(warned, s.VulnatrixID)
		}
	}
	// CWE-693 is discouraged, and Vulnatrix says why it is meant.
	if len(list) != 56 || len(warned) != 1 || warned[0] != "VX-MISC-03" {
		t.Errorf("%d templates, a CWE warning on %v; want exactly VX-MISC-03", len(list), warned)
	}
	misc := e.importedTemplate(t, "VX-MISC-03")
	o := misc.Vulnatrix
	if o == nil || o.Version != "0.1.0" || o.LocalEdit || o.Retired != nil || o.Note.CWE != 693 ||
		!strings.Contains(o.Note.CWERationale, "independent browser protections") {
		t.Errorf("origin = %+v", o)
	}
	if n := e.importedTemplate(t, "VX-AUTH-09").Vulnatrix.Note; n.TypicalCVSS == nil || n.TypicalCVSS.Rationale == "" {
		t.Errorf("note = %+v", n)
	}

	// The same release again changes nothing.
	for _, it := range e.preview(t, f).Items {
		if it.Status != library.VulnatrixUnchanged {
			t.Errorf("%s = %s %v after the import", it.ID, it.Status, it.Changes)
		}
	}
	if res := e.importRelease(t, f); res != (library.VulnatrixResult{}) {
		t.Errorf("second import = %+v", res)
	}

	events := e.auditDetails(t, audit.ActionVulnatrixImport)
	if len(events) != 2 {
		t.Fatalf("%d import events", len(events))
	}
	if d := events[0]; d["version"] != "0.1.0" || d["signature_confirmed"] != "true" || d["created"] != "56" ||
		d["checksums_sha256"] != fmt.Sprintf("%x", sha256.Sum256(f.Checksums)) {
		t.Errorf("event = %v", d)
	}
	if events[1]["signature_confirmed"] != "false" {
		t.Errorf("event = %v", events[1])
	}
	created := e.auditDetails(t, audit.ActionTemplateCreate)
	if len(created) != 56 || created[0]["origin"] != "vulnatrix" || created[0]["vulnatrix_id"] == "" || created[0]["vulnatrix_version"] != "0.1.0" {
		t.Errorf("%d create events, first %v", len(created), created[0])
	}
}

func TestVulnatrixSeverityIsRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := laterRelease(t, "0.1.0", 3, func(f []rawFinding) { f[2]["review"] = map[string]any{"status": "draft"} })
	p := e.preview(t, f)
	ids := []string{p.Items[0].ID, p.Items[1].ID, p.Items[2].ID}
	if p.Items[2].Status != library.VulnatrixNotApproved {
		t.Errorf("a draft = %s", p.Items[2].Status)
	}
	create := func(vid, severity string) library.VulnatrixDecision {
		return library.VulnatrixDecision{ID: vid, Action: library.ActionCreate, Severity: severity}
	}
	for name, tt := range map[string]struct {
		in   []library.VulnatrixDecision
		want []library.DecisionProblem
	}{
		"missing severities": {[]library.VulnatrixDecision{create(ids[0], ""), create(ids[1], "")}, []library.DecisionProblem{
			{ID: ids[0], Reason: library.ReasonSeverityRequired}, {ID: ids[1], Reason: library.ReasonSeverityRequired},
		}},
		"one of two":       {[]library.VulnatrixDecision{create(ids[0], "high"), create(ids[1], "")}, []library.DecisionProblem{{ID: ids[1], Reason: library.ReasonSeverityRequired}}},
		"unknown severity": {[]library.VulnatrixDecision{create(ids[0], "bad")}, []library.DecisionProblem{{ID: ids[0], Reason: findings.ReasonUnknownSeverity}}},
		"not approved":     {[]library.VulnatrixDecision{create(ids[2], "high")}, []library.DecisionProblem{{ID: ids[2], Reason: library.ReasonNotApproved}}},
		"unknown item":     {[]library.VulnatrixDecision{create("VX-<b>-01", "high")}, []library.DecisionProblem{{ID: "items[0]", Reason: library.ReasonUnknownItem}}},
		"twice":            {[]library.VulnatrixDecision{create(ids[0], "high"), create(ids[0], "low")}, []library.DecisionProblem{{ID: ids[0], Reason: findings.ReasonDuplicate}}},
		"unknown action": {[]library.VulnatrixDecision{{ID: ids[0], Action: "drop"}}, []library.DecisionProblem{
			{ID: ids[0], Reason: library.ReasonUnknownAction},
		}},
		"severity of an update": {[]library.VulnatrixDecision{{ID: ids[0], Action: library.ActionUpdate, TemplateVersion: 1, Severity: "low"}}, []library.DecisionProblem{
			{ID: ids[0], Reason: findings.ReasonNotApplicable},
		}},
	} {
		_, err := e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: f, Decisions: tt.in})
		var de *library.DecisionError
		if !errors.As(err, &de) || !slices.Equal(de.Problems, tt.want) {
			t.Errorf("%s: err = %v %+v", name, err, de)
		}
	}
	if n := e.count(t); n != 0 {
		t.Errorf("refused imports left %d templates", n)
	}
	// Different severities in one import.
	if _, err := e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{
		Files: f, Decisions: []library.VulnatrixDecision{create(ids[0], "critical"), create(ids[1], "info")},
	}); err != nil {
		t.Fatal(err)
	}
	if a, b := e.importedTemplate(t, ids[0]), e.importedTemplate(t, ids[1]); a.Severity != "critical" || b.Severity != "info" || a.Source != findings.SourceManual {
		t.Errorf("severities %s %s", a.Severity, b.Severity)
	}
}

func textInput(tr library.Translation) findings.TextInput {
	return findings.TextInput{Title: tr.Title, Description: tr.Description, Impact: tr.Impact, Recommendation: tr.Recommendation, References: tr.References}
}

func translation(t *testing.T, tpl library.Template, locale string) library.Translation {
	t.Helper()
	for _, tr := range tpl.Translations {
		if tr.Locale == locale {
			return tr
		}
	}
	t.Fatalf("no %s translation", locale)
	return library.Translation{}
}

// A new release changes what it says about a finding; severity and
// translations are the user's.
func TestVulnatrixReimport(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first := laterRelease(t, "0.1.0", 4, nil)
	e.importRelease(t, first, library.VulnatrixNew)
	ids := make([]string, 0, 4)
	for _, it := range e.preview(t, first).Items {
		ids = append(ids, it.ID)
	}

	// The user sets a severity and translates: neither is a local edit.
	tpl := e.importedTemplate(t, ids[0])
	tpl, err := e.svc.Update(t.Context(), e.pete, tpl.ID, tpl.Version, library.Classification{Severity: findings.SeverityInput{Severity: "critical"}})
	if err != nil {
		t.Fatal(err)
	}
	tpl, err = e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, tpl.Version, "de", findings.TextInput{Title: "Titel", Description: "Text"})
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Version != 3 || tpl.Vulnatrix.LocalEdit {
		t.Fatalf("version %d, origin %+v", tpl.Version, tpl.Vulnatrix)
	}

	second := laterRelease(t, "0.2.0", 4, func(f []rawFinding) {
		f[0]["impact"] = "Other impact."
		f[1]["cwe"] = map[string]any{"primary": 79}
		f[2]["cwe"].(map[string]any)["rationale"] = "A new reason."
		// No mapped field, although Vulnatrix's own hash of it is another.
		f[3]["owasp"] = []any{"A01:2025"}
		f[3]["review"].(map[string]any)["contentHash"] = "sha256:" + strings.Repeat("0", 64)
	})
	p := e.preview(t, second)
	for i, want := range []struct {
		status        library.VulnatrixStatus
		changes       string
		sourceChanged bool
	}{
		{library.VulnatrixChanged, "impact", true},
		{library.VulnatrixChanged, "cwe,internal_note", true},
		{library.VulnatrixChanged, "internal_note", false},
		{library.VulnatrixUnchanged, "", false},
	} {
		if it := p.Items[i]; it.Status != want.status || strings.Join(it.Changes, ",") != want.changes || it.SourceChanged != want.sourceChanged {
			t.Errorf("%s = %s %v %t, want %+v", it.ID, it.Status, it.Changes, it.SourceChanged, want)
		}
	}
	untouched := e.importedTemplate(t, ids[3])
	if res := e.importRelease(t, second, library.VulnatrixChanged); res != (library.VulnatrixResult{Updated: 3, Confirmed: 1}) {
		t.Errorf("result = %+v", res)
	}
	got := e.importedTemplate(t, ids[0])
	de := translation(t, got, "de")
	if got.Version != 4 || got.Severity != "critical" || translation(t, got, "en").Impact != "Other impact." ||
		de.Title != "Titel" || !de.SourceChanged || translation(t, got, "en").SourceChanged || got.Vulnatrix.Version != "0.2.0" {
		t.Errorf("template = %+v", got)
	}
	if got := e.importedTemplate(t, ids[1]); got.CWE.ID != 79 || got.Vulnatrix.Note.CWE != 79 || got.Version != 2 {
		t.Errorf("CWE = %+v, version %d", got.CWE, got.Version)
	}
	if got := e.importedTemplate(t, ids[2]); got.Vulnatrix.Note.CWERationale != "A new reason." {
		t.Errorf("note = %+v", got.Vulnatrix.Note)
	}
	// The unchanged one keeps its version; only its release moves on.
	if got := e.importedTemplate(t, ids[3]); got.Version != 1 || got.Vulnatrix.Version != "0.2.0" || !got.UpdatedAt.Equal(untouched.UpdatedAt) {
		t.Errorf("unchanged template = %+v", got)
	}

	// An older release never overwrites a newer one, not even by force.
	old := e.preview(t, first)
	for _, it := range old.Items {
		if it.Status != library.VulnatrixOlder {
			t.Errorf("%s of the older release = %s", it.ID, it.Status)
		}
	}
	_, err = e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: first, Decisions: []library.VulnatrixDecision{
		{ID: ids[0], Action: library.ActionOverwrite, TemplateVersion: got.Version},
	}})
	var stale *library.StaleError
	if !errors.As(err, &stale) {
		t.Errorf("import of an older release: %v", err)
	}

	// A user clears the mark; the text and its author stay.
	got, err = e.svc.ClearSourceChanged(t.Context(), e.ada, got.ID, got.Version, "de")
	if err != nil {
		t.Fatal(err)
	}
	if tr := translation(t, got, "de"); tr.SourceChanged || tr.UpdatedBy.ID != e.peteID || got.Version != 5 {
		t.Errorf("translation = %+v, version %d", tr, got.Version)
	}
	if again, err := e.svc.ClearSourceChanged(t.Context(), e.ada, got.ID, got.Version, "de"); err != nil || again.Version != 5 {
		t.Errorf("clearing twice: %d, %v", again.Version, err)
	}
	if _, err := e.svc.ClearSourceChanged(t.Context(), e.ada, got.ID, got.Version, "fr"); !errors.Is(err, library.ErrNotFound) {
		t.Errorf("clearing a missing translation: %v", err)
	}
	if _, err := e.svc.ClearSourceChanged(t.Context(), e.ada, got.ID, 1, "de"); !errors.Is(err, library.ErrVersionMismatch) {
		t.Errorf("clearing with an old version: %v", err)
	}
}

// A text or a CWE that was corrected here is not lost without a decision about
// this very template.
func TestVulnatrixLocalEdit(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*testing.T, *env, library.Template) library.Template{
		"text": func(t *testing.T, e *env, tpl library.Template) library.Template {
			in := textInput(tpl.Translations[0])
			in.Impact = "Our own impact."
			tpl, err := e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, tpl.Version, "en", in)
			if err != nil {
				t.Fatal(err)
			}
			return tpl
		},
		"CWE": func(t *testing.T, e *env, tpl library.Template) library.Template {
			tpl, err := e.svc.Update(t.Context(), e.pete, tpl.ID, tpl.Version, library.Classification{
				Severity: findings.SeverityInput{Severity: string(tpl.Severity)}, CWE: new(1021),
			})
			if err != nil {
				t.Fatal(err)
			}
			return tpl
		},
		"CWE removed": func(t *testing.T, e *env, tpl library.Template) library.Template {
			tpl, err := e.svc.Update(t.Context(), e.pete, tpl.ID, tpl.Version, library.Classification{
				Severity: findings.SeverityInput{Severity: string(tpl.Severity)}, CWE: new(0),
			})
			if err != nil {
				t.Fatal(err)
			}
			return tpl
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			first := laterRelease(t, "0.1.0", 2, nil)
			e.importRelease(t, first, library.VulnatrixNew)
			vid := e.preview(t, first).Items[0].ID
			original := e.importedTemplate(t, vid)
			edited := change(t, e, original)
			if !edited.Vulnatrix.LocalEdit {
				t.Error("the template is not marked as edited here")
			}

			// The same release, and a later one with a new text for both.
			if it := statusOf(t, e.preview(t, first), vid); it.Status != library.VulnatrixLocalEdit || it.SourceChanged {
				t.Errorf("same release: %s %t", it.Status, it.SourceChanged)
			}
			second := laterRelease(t, "0.2.0", 2, func(f []rawFinding) {
				f[0]["remediation"], f[1]["remediation"] = "New fix.", "New fix."
			})
			if it := statusOf(t, e.preview(t, second), vid); it.Status != library.VulnatrixLocalEdit || !it.SourceChanged {
				t.Errorf("later release: %s %t", it.Status, it.SourceChanged)
			}
			// Taking every change leaves it as it is.
			if res := e.importRelease(t, second, library.VulnatrixChanged); res != (library.VulnatrixResult{Updated: 1}) {
				t.Errorf("result = %+v", res)
			}
			got := e.importedTemplate(t, vid)
			if got.Version != edited.Version || got.Vulnatrix.Version != "0.1.0" || !got.Vulnatrix.LocalEdit ||
				textInput(got.Translations[0]) != textInput(edited.Translations[0]) || (got.CWE == nil) != (edited.CWE == nil) ||
				got.CWE != nil && got.CWE.ID != edited.CWE.ID {
				t.Errorf("the skipped template changed: %+v", got)
			}
			// "update" is not a way around the decision to overwrite.
			_, err := e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: second, Decisions: []library.VulnatrixDecision{
				{ID: vid, Action: library.ActionUpdate, TemplateVersion: got.Version},
			}})
			var stale *library.StaleError
			if !errors.As(err, &stale) || !slices.Equal(stale.IDs, []string{vid}) {
				t.Errorf("update of an edited template: %v", err)
			}
			if res := e.importRelease(t, second, library.VulnatrixLocalEdit); res != (library.VulnatrixResult{Overwritten: 1}) {
				t.Errorf("result = %+v", res)
			}
			got = e.importedTemplate(t, vid)
			if got.Vulnatrix.LocalEdit || got.CWE == nil || got.CWE.ID != original.CWE.ID || got.Translations[0].Recommendation != "New fix." ||
				got.Translations[0].Impact != original.Translations[0].Impact {
				t.Errorf("overwritten template = %+v", got)
			}
			events := e.auditDetails(t, audit.ActionTemplateUpdate)
			if last := events[len(events)-1]; last["overwrote_local_edit"] != "true" || last["vulnatrix_id"] != vid {
				t.Errorf("event = %v", last)
			}
		})
	}
}

// An edit that the next release makes as well is not in conflict with it.
func TestVulnatrixLocalEditMadeUpstream(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first := laterRelease(t, "0.1.0", 1, nil)
	e.importRelease(t, first, library.VulnatrixNew)
	tpl := e.importedTemplate(t, e.preview(t, first).Items[0].ID)
	in := textInput(tpl.Translations[0])
	in.Impact = "Better."
	if _, err := e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, tpl.Version, "en", in); err != nil {
		t.Fatal(err)
	}
	second := laterRelease(t, "0.2.0", 1, func(f []rawFinding) { f[0]["impact"] = "Better." })
	if it := e.preview(t, second).Items[0]; it.Status != library.VulnatrixUnchanged {
		t.Errorf("status = %s %v", it.Status, it.Changes)
	}
	if res := e.importRelease(t, second); res != (library.VulnatrixResult{Confirmed: 1}) {
		t.Errorf("result = %+v", res)
	}
	if got := e.importedTemplate(t, tpl.VulnatrixID); got.Vulnatrix.LocalEdit || got.Vulnatrix.Version != "0.2.0" {
		t.Errorf("origin = %+v", got.Vulnatrix)
	}
}

func TestVulnatrixUnknownCWE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := laterRelease(t, "0.1.0", 1, func(f []rawFinding) { f[0]["cwe"] = map[string]any{"primary": 99999} })
	p := e.preview(t, f)
	if it := p.Items[0]; it.CWE != 0 || !it.Note.CWEUnknown {
		t.Errorf("item = %+v", it)
	}
	e.importRelease(t, f, library.VulnatrixNew)
	tpl := e.importedTemplate(t, p.Items[0].ID)
	if tpl.CWE != nil || !tpl.Vulnatrix.Note.CWEUnknown || tpl.Vulnatrix.Note.CWE != 99999 || tpl.Vulnatrix.LocalEdit {
		t.Errorf("CWE %v, origin %+v", tpl.CWE, tpl.Vulnatrix)
	}
	// What the import may do stays refused for people.
	_, err := e.svc.Update(t.Context(), e.pete, tpl.ID, tpl.Version, library.Classification{
		Severity: findings.SeverityInput{Severity: "low"}, CWE: new(99999),
	})
	if got := fieldReason(err); got != "cwe:"+findings.ReasonUnknownCWE {
		t.Errorf("manual input: %v", err)
	}
}

func TestVulnatrixRetired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first := laterRelease(t, "0.1.0", 2, nil)
	p := e.preview(t, first)
	kept, never := p.Items[0].ID, p.Items[1].ID
	if _, err := e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: first, Decisions: decide(p, library.VulnatrixNew)[:1]}); err != nil {
		t.Fatal(err)
	}
	// Edited here: the mark does not touch the text, so that is no obstacle.
	tpl := e.importedTemplate(t, kept)
	in := textInput(tpl.Translations[0])
	in.Impact = "Ours."
	tpl, err := e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, tpl.Version, "en", in)
	if err != nil {
		t.Fatal(err)
	}
	second := laterRelease(t, "0.2.0", 2, func(f []rawFinding) {
		for _, x := range f {
			x["retired"] = map[string]any{"since": "0.2.0", "reason": "Merged into another.", "replacedBy": "VX-MISC-01"}
			x["title"] = "Another title"
		}
	})
	p = e.preview(t, second)
	if a, b := statusOf(t, p, kept), statusOf(t, p, never); a.Status != library.VulnatrixRetire || b.Status != library.VulnatrixRetired {
		t.Errorf("statuses %s, %s", a.Status, b.Status)
	}
	_, err = e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: second, Decisions: []library.VulnatrixDecision{
		{ID: never, Action: library.ActionCreate, Severity: "low"},
	}})
	var de *library.DecisionError
	if !errors.As(err, &de) || de.Problems[0].Reason != library.ReasonRetired {
		t.Errorf("importing a retired finding: %v", err)
	}
	if res := e.importRelease(t, second, library.VulnatrixRetire); res != (library.VulnatrixResult{Retired: 1}) {
		t.Errorf("result = %+v", res)
	}
	got := e.importedTemplate(t, kept)
	want := vulnatrix.Retired{Since: "0.2.0", Reason: "Merged into another.", ReplacedBy: "VX-MISC-01"}
	if !got.Retired || got.Vulnatrix.Retired == nil || *got.Vulnatrix.Retired != want || got.Title != tpl.Title ||
		got.Translations[0].Impact != "Ours." || got.Version != tpl.Version+1 || !got.Vulnatrix.LocalEdit {
		t.Errorf("retired template = %+v, %+v", got, got.Vulnatrix)
	}
	third := laterRelease(t, "0.3.0", 2, func(f []rawFinding) {
		for _, x := range f {
			x["retired"] = map[string]any{"since": "0.2.0", "reason": "Merged into another.", "replacedBy": "VX-MISC-01"}
		}
	})
	if it := statusOf(t, e.preview(t, third), kept); it.Status != library.VulnatrixUnchanged {
		t.Errorf("marked before = %s", it.Status)
	}
	e.importRelease(t, third)
	if got := e.importedTemplate(t, kept); !got.Vulnatrix.LocalEdit || got.Vulnatrix.Version != "0.3.0" {
		t.Errorf("the confirmed template lost its local edit: %+v", got.Vulnatrix)
	}
}

// One decision that no longer holds stops all of them.
func TestVulnatrixImportIsAtomic(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first := laterRelease(t, "0.1.0", 2, nil)
	e.importRelease(t, first, library.VulnatrixNew)
	second := laterRelease(t, "0.2.0", 5, func(f []rawFinding) {
		f[0]["impact"], f[1]["impact"] = "New.", "New."
	})
	p := e.preview(t, second)
	decisions := decide(p, library.VulnatrixNew, library.VulnatrixChanged)
	if len(decisions) != 5 {
		t.Fatalf("%d decisions", len(decisions))
	}
	// Even a change of the severity, which the import keeps, is a new version
	// that the admin has not seen.
	changed := e.importedTemplate(t, p.Items[1].ID)
	if _, err := e.svc.Update(t.Context(), e.pete, changed.ID, changed.Version, library.Classification{Severity: findings.SeverityInput{Severity: "low"}}); err != nil {
		t.Fatal(err)
	}
	run := func() error {
		_, err := e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: second, Decisions: decisions})
		return err
	}
	var stale *library.StaleError
	if err := run(); !errors.As(err, &stale) || !slices.Equal(stale.IDs, []string{p.Items[1].ID}) {
		t.Errorf("err = %v", err)
	}
	if n := e.count(t); n != 2 {
		t.Errorf("%d templates after a refused import", n)
	}
	if got := e.importedTemplate(t, p.Items[0].ID); got.Version != 1 || got.Vulnatrix.Version != "0.1.0" {
		t.Errorf("a refused import changed %+v", got.Summary)
	}

	// A deleted template is a change as well.
	fresh := e.importedTemplate(t, p.Items[0].ID)
	if err := e.svc.Delete(t.Context(), e.ada, fresh.ID, fresh.Version); err != nil {
		t.Fatal(err)
	}
	if err := run(); !errors.As(err, &stale) || len(stale.IDs) != 2 {
		t.Errorf("after a deletion: %v", err)
	}
	if got := len(e.auditDetails(t, audit.ActionVulnatrixImport)); got != 1 {
		t.Errorf("%d import events, want only the first import", got)
	}
}

// Two admins import the same release at once: one wins, nothing is doubled.
func TestVulnatrixConcurrentImports(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := laterRelease(t, "0.1.0", 10, nil)
	decisions := decide(e.preview(t, f), library.VulnatrixNew)
	errs := make([]error, 4)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: f, Decisions: decisions})
		})
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		var stale *library.StaleError
		switch {
		case err == nil:
			won++
		case !errors.As(err, &stale):
			t.Errorf("err = %v", err)
		}
	}
	if n := e.count(t); won != 1 || n != 10 {
		t.Errorf("%d imports won, %d templates", won, n)
	}
}

// A template from a finding is a new text: it takes the CWE, not the origin.
func TestVulnatrixOriginOfFindings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := releaseFiles(t)
	p := e.preview(t, f)
	var d []library.VulnatrixDecision
	for _, x := range decide(p, library.VulnatrixNew) {
		if x.ID == "VX-MISC-03" {
			d = append(d, x)
		}
	}
	if _, err := e.svc.ImportVulnatrix(t.Context(), e.ada, library.VulnatrixImport{Files: f, Decisions: d}); err != nil {
		t.Fatal(err)
	}
	tpl := e.importedTemplate(t, "VX-MISC-03")
	eid := e.engagement(t, "en")
	fd, err := e.findings.CreateFromTemplate(t.Context(), e.peteSc, e.pete, eid, tpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fd.Vulnatrix == nil || fd.Vulnatrix.ID != "VX-MISC-03" || fd.Vulnatrix.Version != "0.1.0" ||
		fd.Vulnatrix.Note.CWERationale == "" || fd.CVSS != nil || fd.CWE.ID != 693 {
		t.Errorf("finding = %+v, origin %+v", fd.Summary, fd.Vulnatrix)
	}
	// The finding keeps its origin without the template.
	if err := e.svc.Delete(t.Context(), e.ada, tpl.ID, tpl.Version); err != nil {
		t.Fatal(err)
	}
	if got, err := e.findings.Get(t.Context(), e.peteSc, eid, fd.ID); err != nil || got.Vulnatrix == nil {
		t.Errorf("finding without its template: %+v, %v", got.Vulnatrix, err)
	}
	saved, err := e.svc.CreateFromFinding(t.Context(), e.peteSc, e.pete, eid, fd.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.CWE == nil || saved.CWE.ID != 693 || saved.Vulnatrix != nil || saved.VulnatrixID != "" {
		t.Errorf("template from the finding: CWE %v, origin %+v", saved.CWE, saved.Vulnatrix)
	}
	if own, err := e.findings.Create(t.Context(), e.peteSc, e.pete, eid, findings.Input{Title: "Own", Severity: "low"}); err != nil || own.Vulnatrix != nil {
		t.Errorf("own finding: %+v, %v", own.Vulnatrix, err)
	}
}
