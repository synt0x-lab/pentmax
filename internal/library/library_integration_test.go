//go:build integration

package library_test

import (
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

// locales are the configured report locales of the test services.
var locales = []string{"en", "de", "fr"}

type env struct {
	svc         *library.Service
	findings    *findings.Service
	engagements *engagements.Service
	db          *sql.DB
	rec         *audit.Log
	ada, pete   audit.Actor
	all, peteSc policy.InternalScope
	paulSc      policy.InternalScope
	client      id.ID
	peteID      id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	e := &env{
		svc:         library.New(library.Options{DB: pool, Audit: rec, Locales: locales}),
		findings:    findings.New(findings.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t)}),
		engagements: engagements.New(engagements.Options{DB: pool, Audit: rec, Locales: locales}),
		db:          pool,
		rec:         rec,
	}
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	e.peteID = e.user(t, "pete@example.test", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: e.peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.all = scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, e.peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)
	cl, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: "ACME Ltd"})
	if err != nil {
		t.Fatal(err)
	}
	e.client = cl.ID
	return e
}

func scopeOf(t *testing.T, uid id.ID, role identity.Role) policy.InternalScope {
	t.Helper()
	sc, ok := policy.InternalScopeFor(identity.Principal{UserID: uid, Role: role, State: identity.StateFull})
	if !ok {
		t.Fatalf("no scope for %s", role)
	}
	return sc
}

func (e *env) user(t *testing.T, email string, role identity.Role) id.ID {
	t.Helper()
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.New(e.db).CreateUser(t.Context(), store.CreateUserParams{
		ID: uid, Email: email, DisplayName: strings.Split(email, "@")[0], Role: string(role),
	}); err != nil {
		t.Fatal(err)
	}
	return uid
}

// engagement creates an engagement in locale, owned by Pete.
func (e *env) engagement(t *testing.T, locale string) id.ID {
	t.Helper()
	g, err := e.engagements.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{
		ClientID: e.client, Name: "E " + locale, ReportLocale: locale, OwnerID: e.peteID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return g.ID
}

func (e *env) template(t *testing.T, locale, title string) library.Template {
	t.Helper()
	tpl, err := e.svc.Create(t.Context(), e.pete, library.NewTemplate{
		Classification: library.Classification{
			Severity: findings.SeverityInput{CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, CWE: new(89),
		},
		Locale: locale,
		Text: findings.TextInput{
			Title: title, Description: "**" + locale + "** description", Impact: "impact", Recommendation: "fix", References: "- ref",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return tpl
}

func fieldReason(err error) string {
	var fe *library.FieldError
	if errors.As(err, &fe) {
		return fe.Field + ":" + fe.Reason
	}
	return ""
}

func TestTemplateLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	tpl := e.template(t, "", "SQL injection")
	if tpl.SourceLocale != "en" || tpl.Title != "SQL injection" || tpl.Version != 1 || tpl.Severity != findings.SeverityCritical ||
		tpl.Source != findings.SourceCVSS || tpl.CVSS == nil || tpl.CVSS.Tenths != 98 || !slices.Equal(tpl.Locales, []string{"en"}) {
		t.Fatalf("created %+v", tpl.Summary)
	}
	if tr := tpl.Translations[0]; tr.Docs.Description.Type != "document" || len(tr.Docs.Description.Children) == 0 {
		t.Errorf("no document tree: %+v", tr.Docs.Description)
	}

	// A translation bumps the version; an unchanged save keeps it.
	tpl, err := e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, 1, "de", findings.TextInput{Title: "SQL-Injection", Description: "de"})
	if err != nil || tpl.Version != 2 || !slices.Equal(tpl.Locales, []string{"de", "en"}) {
		t.Fatalf("put de = %+v, %v", tpl.Summary, err)
	}
	if tpl, err = e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, 2, "de", findings.TextInput{Title: " SQL-Injection ", Description: "de\n"}); err != nil || tpl.Version != 2 {
		t.Errorf("unchanged put = %d, %v", tpl.Version, err)
	}
	if _, err := e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, 1, "de", findings.TextInput{Title: "x"}); !errors.Is(err, library.ErrVersionMismatch) {
		t.Errorf("stale put = %v", err)
	}
	// Severity changes; an override needs a reason.
	if _, err := e.svc.Update(t.Context(), e.pete, tpl.ID, 2, library.Classification{Severity: findings.SeverityInput{CVSS: tpl.CVSS.Vector, Severity: "low"}}); fieldReason(err) != "severity_reason:required" {
		t.Errorf("override without reason = %v", err)
	}
	tpl, err = e.svc.Update(t.Context(), e.pete, tpl.ID, 2, library.Classification{Severity: findings.SeverityInput{CVSS: tpl.CVSS.Vector, Severity: "low", Reason: "internal only"}})
	if err != nil || tpl.Version != 3 || tpl.Severity != findings.SeverityLow || tpl.Source != findings.SourceManual || tpl.SeverityReason != "internal only" {
		t.Fatalf("override = %+v, %v", tpl.Summary, err)
	}

	// The source translation stays; others can go.
	if _, err := e.svc.DeleteTranslation(t.Context(), e.pete, tpl.ID, 3, "en"); !errors.Is(err, library.ErrSourceTranslation) {
		t.Errorf("delete source = %v", err)
	}
	if _, err := e.svc.DeleteTranslation(t.Context(), e.pete, tpl.ID, 3, "fr"); !errors.Is(err, library.ErrNotFound) {
		t.Errorf("delete missing = %v", err)
	}
	if tpl, err = e.svc.DeleteTranslation(t.Context(), e.pete, tpl.ID, 3, "de"); err != nil || tpl.Version != 4 || len(tpl.Translations) != 1 {
		t.Errorf("delete de = %+v, %v", tpl.Summary, err)
	}

	list, err := e.svc.List(t.Context())
	if err != nil || len(list) != 1 || list[0].Title != "SQL injection" || list[0].Version != 4 {
		t.Errorf("list = %+v, %v", list, err)
	}
	if err := e.svc.Delete(t.Context(), e.ada, tpl.ID, 3); !errors.Is(err, library.ErrVersionMismatch) {
		t.Errorf("stale delete = %v", err)
	}
	if err := e.svc.Delete(t.Context(), e.ada, tpl.ID, 4); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(t.Context(), e.ada.UserID, tpl.ID); !errors.Is(err, library.ErrNotFound) {
		t.Errorf("get deleted = %v", err)
	}

	// The audit log names locales and fields, never the text.
	for _, ev := range audittest.Events(t, e.db) {
		if !strings.HasPrefix(ev.Action, "library.") {
			continue
		}
		for k, v := range ev.Details {
			if strings.Contains(v, "SQL") || strings.Contains(v, "internal only") {
				t.Errorf("%s detail %s = %q leaks text", ev.Action, k, v)
			}
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionTemplateTranslationPut, audit.OutcomeSuccess); !ok || ev.Details["locale"] != "de" {
		t.Errorf("translation event = %+v", ev)
	}
}

func TestTemplateCWE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.template(t, "", "SQL injection")
	if tpl.CWE == nil || tpl.CWE.ID != 89 || tpl.CWE.Name == "" {
		t.Fatalf("created with %+v", tpl.CWE)
	}
	set := func(n *int, want int, version uint32) {
		t.Helper()
		got, err := e.svc.Update(t.Context(), e.pete, tpl.ID, tpl.Version, library.Classification{
			Severity: findings.SeverityInput{CVSS: tpl.CVSS.Vector}, CWE: n,
		})
		if err != nil {
			t.Fatal(err)
		}
		tpl = got
		if num := cweOf(tpl.CWE); num != want || tpl.Version != version {
			t.Errorf("CWE = %d at version %d, want %d at %d", num, tpl.Version, want, version)
		}
	}
	set(nil, 89, 1) // Absent keeps it; nothing changed.
	set(new(564), 564, 2)
	if ev, _ := audittest.Find(t, e.db, audit.ActionTemplateUpdate, audit.OutcomeSuccess); ev.Details["changed"] != "cwe" {
		t.Errorf("event = %+v", ev.Details)
	}
	set(new(0), 0, 3)
	if _, err := e.svc.Update(t.Context(), e.pete, tpl.ID, 3, library.Classification{
		Severity: findings.SeverityInput{CVSS: tpl.CVSS.Vector}, CWE: new(99999),
	}); fieldReason(err) != "cwe:unknown_cwe" {
		t.Errorf("unknown = %v", err)
	}
	set(new(89), 89, 4)

	// Both copies take it over; later changes of the template stay there.
	eid := e.engagement(t, "en")
	f, err := e.findings.CreateFromTemplate(t.Context(), e.peteSc, e.pete, eid, tpl.ID)
	if err != nil || cweOf(f.CWE) != 89 {
		t.Fatalf("copied finding = %+v, %v", f.CWE, err)
	}
	set(new(0), 0, 5)
	if f, err = e.findings.Get(t.Context(), e.peteSc, eid, f.ID); err != nil || cweOf(f.CWE) != 89 {
		t.Errorf("after the template changed = %+v, %v", f.CWE, err)
	}
	saved, err := e.svc.CreateFromFinding(t.Context(), e.peteSc, e.pete, eid, f.ID)
	if err != nil || cweOf(saved.CWE) != 89 {
		t.Errorf("template from the finding = %+v, %v", saved.CWE, err)
	}
	list, err := e.svc.List(t.Context())
	if err != nil || len(list) != 2 || cweOf(list[0].CWE)+cweOf(list[1].CWE) != 89 {
		t.Errorf("list = %+v, %v", list, err)
	}
}

func cweOf(e *cwe.Entry) int {
	if e == nil {
		return 0
	}
	return e.ID
}

func TestTemplateValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for name, c := range map[string]struct {
		in   library.NewTemplate
		want string
	}{
		"no title":          {library.NewTemplate{Classification: library.Classification{Severity: findings.SeverityInput{Severity: "low"}}}, "title:required"},
		"no severity":       {library.NewTemplate{Text: findings.TextInput{Title: "T"}}, "severity:required"},
		"unknown locale":    {library.NewTemplate{Locale: "hu", Classification: library.Classification{Severity: findings.SeverityInput{Severity: "low"}}, Text: findings.TextInput{Title: "T"}}, "locale:unknown_locale"},
		"evidence ref":      {library.NewTemplate{Classification: library.Classification{Severity: findings.SeverityInput{Severity: "low"}}, Text: findings.TextInput{Title: "T", Impact: "![shot](evidence:1)"}}, "impact:unknown_evidence"},
		"unknown CWE":       {library.NewTemplate{Classification: library.Classification{Severity: findings.SeverityInput{Severity: "low"}, CWE: new(99999)}, Text: findings.TextInput{Title: "T"}}, "cwe:unknown_cwe"},
		"bad cvss":          {library.NewTemplate{Classification: library.Classification{Severity: findings.SeverityInput{CVSS: "CVSS:3.0/AV:N"}}, Text: findings.TextInput{Title: "T"}}, "cvss:unsupported_version"},
		"reason w/o vector": {library.NewTemplate{Classification: library.Classification{Severity: findings.SeverityInput{Severity: "low", Reason: "x"}}, Text: findings.TextInput{Title: "T"}}, "severity_reason:not_applicable"},
	} {
		if _, err := e.svc.Create(t.Context(), e.pete, c.in); fieldReason(err) != c.want {
			t.Errorf("%s: err = %v, want %s", name, err, c.want)
		}
	}
	tpl := e.template(t, "en", "T")
	if _, err := e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, 1, "hu", findings.TextInput{Title: "T"}); fieldReason(err) != "locale:unknown_locale" {
		t.Errorf("unknown translation locale = %v", err)
	}
	if list, _ := e.svc.List(t.Context()); len(list) != 1 {
		t.Errorf("invalid input created templates: %d", len(list))
	}
}

// TestLocaleRemovedFromConfiguration: translations in a locale that is no
// longer configured stay editable and deletable, but none are added.
func TestLocaleRemovedFromConfiguration(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.template(t, "en", "T")
	tpl, err := e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, 1, "de", findings.TextInput{Title: "D"})
	if err != nil {
		t.Fatal(err)
	}
	enOnly := library.New(library.Options{DB: e.db, Audit: e.rec, Locales: []string{"en"}})
	if tpl, err = enOnly.PutTranslation(t.Context(), e.pete, tpl.ID, tpl.Version, "de", findings.TextInput{Title: "D2"}); err != nil {
		t.Errorf("edit removed locale = %v", err)
	}
	if _, err := enOnly.PutTranslation(t.Context(), e.pete, tpl.ID, tpl.Version, "fr", findings.TextInput{Title: "F"}); fieldReason(err) != "locale:unknown_locale" {
		t.Errorf("add removed locale = %v", err)
	}
	if _, err := enOnly.DeleteTranslation(t.Context(), e.pete, tpl.ID, tpl.Version, "de"); err != nil {
		t.Errorf("delete removed locale = %v", err)
	}
}

// TestFindingFromTemplate covers the finding library: the copy takes the
// engagement's locale, falls back to en with a flag, and later edits of the
// template do not alter the finding.
func TestFindingFromTemplate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.template(t, "en", "SQL injection")
	tpl, err := e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, 1, "de", findings.TextInput{Title: "SQL-Injection", Description: "deutsch"})
	if err != nil {
		t.Fatal(err)
	}
	en, de, fr := e.engagement(t, "en"), e.engagement(t, "de"), e.engagement(t, "fr")

	cases := []struct {
		eid           id.ID
		title, locale string
		flagged       bool
	}{
		{en, "SQL injection", "en", false},
		{de, "SQL-Injection", "de", false},
		{fr, "SQL injection", "en", true},
	}
	copies := make([]findings.Finding, 0, len(cases))
	for _, c := range cases {
		f, err := e.findings.CreateFromTemplate(t.Context(), e.peteSc, e.pete, c.eid, tpl.ID)
		if err != nil {
			t.Fatal(err)
		}
		if f.Title != c.title || f.TranslationNeeded != c.flagged || f.Template == nil || f.Template.ID == nil ||
			*f.Template.ID != tpl.ID || f.Template.Version != 2 || f.Template.Locale != c.locale ||
			f.Severity != findings.SeverityCritical || f.Source != findings.SourceCVSS || f.CVSS == nil || len(f.Assets) != 0 {
			t.Errorf("copy into %s = %+v / %+v", c.locale, f.Summary, f.Template)
		}
		copies = append(copies, f)
	}
	if list, _ := e.findings.List(t.Context(), e.peteSc, fr); len(list) != 1 || !list[0].TranslationNeeded {
		t.Errorf("list does not flag the copy: %+v", list)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionFindingCreate, audit.OutcomeSuccess); !ok || ev.Details["template_id"] != tpl.ID.String() {
		t.Errorf("finding.create = %+v", ev)
	}

	// Editing and deleting the template leaves the findings as they were.
	if tpl, err = e.svc.PutTranslation(t.Context(), e.pete, tpl.ID, tpl.Version, "en", findings.TextInput{Title: "Changed"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Update(t.Context(), e.pete, tpl.ID, tpl.Version, library.Classification{Severity: findings.SeverityInput{Severity: "info"}}); err != nil {
		t.Fatal(err)
	}
	f, err := e.findings.Get(t.Context(), e.peteSc, en, copies[0].ID)
	if err != nil || f.Title != "SQL injection" || f.Description != copies[0].Description || f.Severity != findings.SeverityCritical || f.Version != 1 {
		t.Errorf("template edit changed the finding: %+v, %v", f.Summary, err)
	}
	cur, _ := e.svc.Get(t.Context(), e.ada.UserID, tpl.ID)
	if err := e.svc.Delete(t.Context(), e.ada, tpl.ID, cur.Version); err != nil {
		t.Fatal(err)
	}
	f, err = e.findings.Get(t.Context(), e.peteSc, fr, copies[2].ID)
	if err != nil || f.Title != "SQL injection" || f.Template == nil || f.Template.ID != nil || f.Template.Version != 2 || f.Template.Locale != "en" {
		t.Errorf("after template deletion: %+v / %+v, %v", f.Summary, f.Template, err)
	}

	// The flag is cleared by an explicit update; a finding not copied from a
	// template cannot be flagged.
	no, yes := false, true
	f, err = e.findings.Update(t.Context(), e.peteSc, e.pete, fr, f.ID, f.Version, findings.Input{
		Title: "Injection SQL", Severity: "critical", Description: f.Description, TranslationNeeded: &no,
	})
	if err != nil || f.TranslationNeeded {
		t.Errorf("clear flag = %v, %v", f.TranslationNeeded, err)
	}
	plain, err := e.findings.Create(t.Context(), e.peteSc, e.pete, en, findings.Input{Title: "P", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	var fe *findings.FieldError
	if _, err := e.findings.Update(t.Context(), e.peteSc, e.pete, en, plain.ID, plain.Version, findings.Input{
		Title: "P", Severity: "low", TranslationNeeded: &yes,
	}); !errors.As(err, &fe) || fe.Field != "translation_needed" {
		t.Errorf("flag a plain finding = %v", err)
	}

	// Unknown templates and foreign engagements.
	missing, _ := id.New()
	if _, err := e.findings.CreateFromTemplate(t.Context(), e.peteSc, e.pete, en, missing); !errors.Is(err, findings.ErrTemplateNotFound) {
		t.Errorf("missing template = %v", err)
	}
	other := e.template(t, "en", "Other")
	if _, err := e.findings.CreateFromTemplate(t.Context(), e.paulSc, e.pete, en, other.ID); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("foreign engagement = %v", err)
	}
}

// TestCopyFallsBackToSourceLocale: a template without en is copied in its
// source locale, flagged.
func TestCopyFallsBackToSourceLocale(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.template(t, "de", "Nur deutsch")
	f, err := e.findings.CreateFromTemplate(t.Context(), e.peteSc, e.pete, e.engagement(t, "fr"), tpl.ID)
	if err != nil || f.Title != "Nur deutsch" || !f.TranslationNeeded || f.Template.Locale != "de" {
		t.Errorf("copy = %+v / %+v, %v", f.Summary, f.Template, err)
	}
	if list, _ := e.svc.List(t.Context()); len(list) != 1 || list[0].Title != "Nur deutsch" || list[0].SourceLocale != "de" {
		t.Errorf("list = %+v", list)
	}
}

func TestSaveFindingAsTemplate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	de := e.engagement(t, "de")
	f, err := e.findings.Create(t.Context(), e.peteSc, e.pete, de, findings.Input{
		Title: "Offene Weiterleitung", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Severity: "low", SeverityReason: "Nur intern",
		Description: "Beschreibung", Impact: "Auswirkung", Recommendation: "Empfehlung", References: "- OWASP",
		Assets: []findings.AssetInput{{Type: "domain", Value: "app.acme.example"}}, Acknowledge: []string{"asset.not_in_scope@0"}, Reason: "ok",
	})
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := e.svc.CreateFromFinding(t.Context(), e.peteSc, e.pete, de, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tpl.SourceLocale != "de" || tpl.Title != "Offene Weiterleitung" || tpl.Severity != findings.SeverityLow ||
		tpl.Source != findings.SourceManual || tpl.SeverityReason != "Nur intern" || len(tpl.Translations) != 1 ||
		tpl.Translations[0].Recommendation != "Empfehlung" {
		t.Errorf("template = %+v", tpl)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionTemplateCreate, audit.OutcomeSuccess)
	if !ok || ev.Details["origin"] != "finding" || ev.Details["engagement_id"] != de.String() || ev.Details["finding_id"] != f.ID.String() {
		t.Errorf("audit = %+v", ev)
	}

	// Another pentester's engagement is not found; evidence references are
	// refused.
	if _, err := e.svc.CreateFromFinding(t.Context(), e.paulSc, e.pete, de, f.ID); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("foreign finding = %v", err)
	}
	if _, err := e.db.ExecContext(t.Context(), `UPDATE findings SET description = '![x](evidence:1)' WHERE id = ?`, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateFromFinding(t.Context(), e.peteSc, e.pete, de, f.ID); !errors.Is(err, library.ErrEvidenceReferences) {
		t.Errorf("evidence references = %v", err)
	}
	// A report locale that is no longer configured cannot become a source.
	enOnly := library.New(library.Options{DB: e.db, Audit: e.rec, Locales: []string{"en"}})
	if _, err := enOnly.CreateFromFinding(t.Context(), e.peteSc, e.pete, de, f.ID); !errors.Is(err, library.ErrLocaleNotEnabled) {
		t.Errorf("disabled locale = %v", err)
	}
}
