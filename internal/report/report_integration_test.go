//go:build integration

package report

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"image/png"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/report/pdftext"
	"github.com/synt0x-lab/pentmax/internal/roe"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { dbtest.Main(m, &mysqlServer) }

// secret marks text that must never reach report data.
const secret = "SECRET-NOT-IN-REPORT"

type env struct {
	db                  *sql.DB
	rec                 audit.Auditor
	files               *attachments.Service
	findings            *findings.Service
	ada, pete           audit.Actor
	all, peteSc, paulSc policy.InternalScope
	eid                 id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := t.Context()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, nil, nil)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	ring, err := storage.NewKeyring(key)
	if err != nil {
		t.Fatal(err)
	}
	vol, err := storage.OpenVolume(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vol.Close() })
	e := &env{db: pool, rec: rec}
	e.files = attachments.New(attachments.Options{DB: pool, Audit: rec, Keys: ring, Backend: vol, MaxBytes: 1 << 20})
	e.findings = findings.New(findings.Options{DB: pool, Audit: rec, Blobs: e.files})
	adaID := e.user(t, "ada@example.test", "Ada Admin", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", "Pete Tester", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", "Paul Other", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.all = scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)

	cs := clients.New(clients.Options{DB: pool, Audit: rec})
	c, err := cs.Create(ctx, e.all, e.ada, clients.ClientInput{Name: "ACME Ltd", Notes: secret + " client notes"})
	must(t, err)
	_, err = cs.CreateContact(ctx, e.all, e.ada, c.ID, clients.ContactInput{Name: secret + " contact", Notes: secret})
	must(t, err)
	es := engagements.New(engagements.Options{DB: pool, Audit: rec})
	g, err := es.Create(ctx, e.all, e.ada, engagements.NewEngagement{
		ClientID: c.ID, Name: "Web app test", Description: secret + " description", OwnerID: peteID,
	})
	must(t, err)
	e.eid = g.ID
	must(t, es.Assign(ctx, e.all, e.ada, e.eid, adaID))

	ss := scope.New(scope.Options{DB: pool, Audit: rec})
	_, err = ss.Create(ctx, e.peteSc, e.pete, e.eid, scope.Input{Type: "domain", Value: "app.example.com", InScope: true, Notes: secret})
	must(t, err)
	_, err = ss.Create(ctx, e.peteSc, e.pete, e.eid, scope.Input{Type: "domain", Value: "admin.example.com", InScope: false, Notes: secret})
	must(t, err)

	rs := roe.New(roe.Options{DB: pool, Audit: rec, Blobs: e.files})
	start := time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC)
	_, err = rs.CreateWindow(ctx, e.peteSc, e.pete, e.eid, roe.WindowInput{StartsAt: start, EndsAt: start.Add(9 * time.Hour), Notes: secret})
	must(t, err)
	auth, err := rs.CreateAuthorization(ctx, e.peteSc, e.pete, e.eid, roe.AuthorizationInput{
		Type: "email", GrantedBy: "Carol Client, CISO", GrantedAt: time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC), Notes: secret,
	})
	must(t, err)
	doc := []byte(secret + " signed letter")
	_, err = e.files.Upload(ctx, e.peteSc, e.pete, e.eid, attachments.AuthorizationDocuments(auth.ID), "letter.txt", int64(len(doc)), bytes.NewReader(doc))
	must(t, err)
	_, err = rs.CreateContact(ctx, e.peteSc, e.pete, e.eid, roe.ContactInput{Name: secret + " on call", Phone: "+36 1 234 5678", Notes: secret})
	must(t, err)
	return e
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func scopeOf(t *testing.T, uid id.ID, role identity.Role) policy.InternalScope {
	t.Helper()
	sc, ok := policy.InternalScopeFor(identity.Principal{UserID: uid, Role: role, State: identity.StateFull})
	if !ok {
		t.Fatalf("no scope for %s", role)
	}
	return sc
}

func (e *env) user(t *testing.T, email, name string, role identity.Role) id.ID {
	t.Helper()
	uid := newID(t)
	must(t, store.New(e.db).CreateUser(t.Context(), store.CreateUserParams{ID: uid, Email: email, DisplayName: name, Role: string(role)}))
	return uid
}

func (e *env) finding(t *testing.T, in findings.Input) findings.Finding {
	t.Helper()
	f, err := e.findings.Create(t.Context(), e.peteSc, e.pete, e.eid, in)
	must(t, err)
	return f
}

var withAuthorizations = Options{IncludeAuthorizations: true}

// TestSnapshot checks what report data holds, in which order, and what it
// leaves out.
func TestSnapshot(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	low := e.finding(t, findings.Input{Title: "Verbose banner", Severity: "low", Description: "Server header."})
	crit := e.finding(t, findings.Input{
		Title: "SQL injection", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Description: "The *id* parameter.", Impact: "Full database.", Recommendation: "Bind parameters.", References: "https://owasp.org/",
		CWE:         new(89),
		Assets:      []findings.AssetInput{{Type: "domain", Value: "app.example.com"}, {Type: "domain", Value: "admin.example.com"}},
		Acknowledge: []string{findings.WarnAssetOutOfScope + "@1"}, Reason: secret + " acknowledgement",
	})
	high := e.finding(t, findings.Input{
		Title: "Stored XSS", Severity: "high", CVSS: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
		SeverityReason: secret + " override", Description: "In comments.",
	})
	_, err := e.findings.AddComment(ctx, e.peteSc, e.pete, e.eid, crit.ID, secret+" comment")
	must(t, err)
	// Trailing bytes make the original differ from any re-encoding.
	shot := append(testPNG(t), []byte("<script>alert(1)</script>")...)
	_, err = e.files.UploadEvidence(ctx, e.peteSc, e.pete, e.eid, crit.ID, "screenshot.png", int64(len(shot)), bytes.NewReader(shot))
	must(t, err)
	notes := []byte("request log")
	_, err = e.files.UploadEvidence(ctx, e.peteSc, e.pete, e.eid, crit.ID, "request.txt", int64(len(notes)), bytes.NewReader(notes))
	must(t, err)
	// A tree of another format is made again from the Markdown.
	_, err = e.db.ExecContext(ctx, `UPDATE findings SET docs = '{}', docs_version = 0 WHERE id = ?`, low.ID)
	must(t, err)

	// Where a finding comes from and the note for its testers are internal.
	_, err = e.db.ExecContext(ctx, `UPDATE findings SET vulnatrix_id = ?, vulnatrix_version = ?, vulnatrix_note = JSON_OBJECT('cwe', 89, 'cwe_rationale', ?)`,
		"VX-"+secret, "1.0.0-"+secret, secret)
	must(t, err)

	at := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	b := NewBuilder(e.db)
	s, err := b.Snapshot(ctx, e.peteSc, e.eid, at, withAuthorizations)
	must(t, err)
	d := s.Data

	if d.Schema != SchemaVersion || d.Locale != "en" || !d.GeneratedAt.Equal(at) {
		t.Errorf("header = %d %q %v", d.Schema, d.Locale, d.GeneratedAt)
	}
	g := d.Engagement
	if g.Name != "Web app test" || g.Client.Name != "ACME Ltd" || g.Owner.Name != "Pete Tester" || g.State != "draft" {
		t.Errorf("engagement = %+v", g)
	}
	if len(g.Team) != 2 || g.Team[0].Name != "Ada Admin" || g.Team[1].Name != "Pete Tester" {
		t.Errorf("team = %+v", g.Team)
	}
	if len(d.Scope) != 2 || !d.Scope[0].InScope || d.Scope[0].Target != "app.example.com" || d.Scope[1].InScope {
		t.Errorf("scope = %+v", d.Scope)
	}
	if len(d.TestingWindows) != 1 || d.TestingWindows[0].StartsAt.Hour() != 8 {
		t.Errorf("windows = %+v", d.TestingWindows)
	}
	if len(d.Authorizations) != 1 || d.Authorizations[0].Documents != 1 || d.Authorizations[0].Type != "email" ||
		d.Authorizations[0].ValidFrom != nil {
		t.Errorf("authorizations = %+v", d.Authorizations)
	}

	// Severity first, then score, then age.
	if len(d.Findings) != 3 {
		t.Fatalf("findings = %d", len(d.Findings))
	}
	for i, want := range []id.ID{crit.ID, high.ID, low.ID} {
		if f := d.Findings[i]; f.ID != want.String() || f.Ref != i+1 {
			t.Errorf("finding %d = %s (ref %d), want %s", i, f.Title, f.Ref, want)
		}
	}
	c := d.Findings[0]
	if c.Severity != "critical" || c.CVSS == nil || c.CVSS.Score != "9.8" || c.CVSS.ScoreTenths != 98 || c.SeveritySource != "cvss" {
		t.Errorf("critical finding = %+v / %+v", c, c.CVSS)
	}
	if len(c.Assets) != 2 || c.Assets[0].Coverage != scope.CoverageIn || c.Assets[1].Coverage != scope.CoverageOut {
		t.Errorf("assets = %+v", c.Assets)
	}
	if len(c.Evidence) != 2 || c.Evidence[0].Image == nil || c.Evidence[0].Image.Path != "evidence/f1-e1.png" ||
		c.Evidence[1].Image != nil || c.Evidence[1].Missing != "not_image" || c.Evidence[1].FileName != "request.txt" {
		t.Errorf("evidence = %+v", c.Evidence)
	}
	if h := d.Findings[1]; h.SeveritySource != "manual" || !strings.Contains(h.SeverityReason, "override") {
		t.Errorf("override = %+v", h)
	}
	if l := d.Findings[2]; len(l.Description.Children) == 0 || l.CVSS != nil {
		t.Errorf("re-parsed finding = %+v", l)
	}
	if d.Summary.Findings != 3 || d.Summary.BySeverity.Critical != 1 || d.Summary.BySeverity.High != 1 || d.Summary.BySeverity.Low != 1 {
		t.Errorf("summary = %+v", d.Summary)
	}

	// Nothing else: no notes, contacts, comments or reasons. The severity
	// override reason is report content.
	data, err := MarshalData(d)
	must(t, err)
	if n := strings.Count(string(data), secret); n != 1 {
		t.Errorf("the data holds %d secrets, want only the severity reason:\n%s", n, data)
	}
	if err := validateJSON(t, compileSchema(t), data); err != nil {
		t.Errorf("schema: %v", err)
	}

	// Same state and time, same data; the admin sees the same.
	again, err := b.Snapshot(ctx, e.all, e.eid, at, withAuthorizations)
	must(t, err)
	data2, err := MarshalData(again.Data)
	must(t, err)
	if !bytes.Equal(data, data2) {
		t.Error("two snapshots of the same state differ")
	}
	// Without the appendix, the authorization records stay out.
	without, err := b.Snapshot(ctx, e.all, e.eid, at, Options{})
	must(t, err)
	if len(without.Data.Authorizations) != 0 || without.Data.Options.IncludeAuthorizations {
		t.Errorf("without the appendix: %+v", without.Data.Authorizations)
	}

	// The CWE is in the data only when the version asks for it.
	if without.Data.Findings[0].CWE != nil || strings.Contains(string(data), "SQL Command") {
		t.Errorf("a CWE without the option: %+v", without.Data.Findings[0].CWE)
	}
	withCWE, err := b.Snapshot(ctx, e.all, e.eid, at, Options{IncludeCWE: true})
	must(t, err)
	if w := withCWE.Data.Findings[0].CWE; w == nil || w.ID != 89 || !strings.Contains(w.Name, "SQL Command") || withCWE.Data.Findings[1].CWE != nil {
		t.Errorf("with the option: %+v, %+v", w, withCWE.Data.Findings[1].CWE)
	}
	data, err = MarshalData(withCWE.Data)
	must(t, err)
	if n := strings.Count(string(data), secret); n != 1 || strings.Contains(string(data), "VX-") {
		t.Errorf("the data with CWE holds %d secrets, want only the severity reason", n)
	}
	if err := validateJSON(t, compileSchema(t), data); err != nil {
		t.Errorf("schema with CWE: %v", err)
	}

	// The bundle carries the rendition, never the original.
	bu := NewBundler(e.files, 16<<20)
	bundle, err := bu.Bundle(ctx, e.peteSc, e.pete, s, everythingTemplate(t))
	must(t, err)
	img := bundle.Files["evidence/f1-e1.png"]
	if _, err := png.Decode(bytes.NewReader(img)); err != nil || bytes.Equal(img, shot) {
		t.Errorf("rendition: decodable=%v, equals original=%v", err == nil, bytes.Equal(img, shot))
	}
	for p, content := range bundle.Files {
		if bytes.Contains(content, []byte(secret+" ")) && p != DataFile {
			t.Errorf("%s holds a secret", p)
		}
	}

	t.Run("render", func(t *testing.T) {
		t.Parallel()
		pdf, err := renderPDF(t, bundle)
		must(t, err)
		text, err := pdftext.Text(pdf)
		must(t, err)
		for _, want := range []string{"Web app test", "ACME Ltd", "SQL injection", "app.example.com", "Carol Client, CISO", "screenshot.png"} {
			if !strings.Contains(text, want) {
				t.Errorf("the PDF lacks %q", want)
			}
		}
	})
}

func TestSnapshotScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	b := NewBuilder(e.db)
	if _, err := b.Snapshot(ctx, e.paulSc, e.eid, time.Now(), Options{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unassigned pentester: %v, want ErrNotFound", err)
	}
	unknown := newID(t)
	if _, err := b.Snapshot(ctx, e.all, unknown, time.Now(), Options{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement: %v, want ErrNotFound", err)
	}
	_, err := e.db.ExecContext(ctx, `UPDATE engagements SET state = 'purged', purged_at = NOW(6), client_name = 'ACME Ltd', purge_report = '{"mode":"manual","deleted":{},"files":0}' WHERE id = ?`, e.eid)
	must(t, err)
	if _, err := b.Snapshot(ctx, e.all, e.eid, time.Now(), Options{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("purged engagement: %v, want ErrNotFound", err)
	}
}

// TestSnapshotIsConsistent deletes evidence between snapshot and bundle:
// the bundle refuses instead of mixing states.
func TestSnapshotIsConsistent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	f := e.finding(t, findings.Input{Title: "Finding", Severity: "medium"})
	shot := testPNG(t)
	ev, err := e.files.UploadEvidence(ctx, e.peteSc, e.pete, e.eid, f.ID, "s.png", int64(len(shot)), bytes.NewReader(shot))
	must(t, err)
	s, err := NewBuilder(e.db).Snapshot(ctx, e.peteSc, e.eid, time.Now(), Options{})
	must(t, err)
	must(t, e.files.DeleteEvidence(ctx, e.peteSc, e.pete, e.eid, f.ID, ev.ID, ev.Version))
	_, err = NewBundler(e.files, 16<<20).Bundle(ctx, e.peteSc, e.pete, s, map[string][]byte{render.Entry: nil, CatalogPath(FallbackLocale): enCatalog(t)})
	if !errors.Is(err, ErrChanged) {
		t.Errorf("Bundle after a deletion = %v, want ErrChanged", err)
	}
}
