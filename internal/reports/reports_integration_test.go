//go:build integration

package reports_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/report/pdftext"
	"github.com/synt0x-lab/pentmax/internal/reports"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/settings"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/templates"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { dbtest.Main(m, &mysqlServer) }

// fakeRenderer makes a stand-in PDF from the data, deterministically, or
// fails with err.
type fakeRenderer struct {
	mu    sync.Mutex
	err   error
	calls int
}

func (f *fakeRenderer) Render(_ context.Context, b render.Bundle, o render.Params, dst io.Writer) (render.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return render.Result{}, f.err
	}
	sum := sha256.Sum256(b.Files[report.DataFile])
	out := []byte("%PDF-1.7 fake " + hex.EncodeToString(sum[:]) + " " + o.CreatedAt.UTC().Format(time.RFC3339))
	n, err := dst.Write(out)
	return render.Result{Bytes: int64(n), SHA256: sha256.Sum256(out)}, err
}

func (f *fakeRenderer) set(err error) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
	return f.calls
}

func (f *fakeRenderer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type env struct {
	db              *sql.DB
	files           *attachments.Service
	templates       *templates.Service
	svc             *reports.Service
	opts            reports.Options
	worker          *jobs.Worker
	lifecycle       *lifecycle.Service
	engagements     *engagements.Service
	findings        *findings.Service
	ada, pete, paul audit.Actor
	all, peteSc     policy.InternalScope
	paulSc          policy.InternalScope
	eid             id.ID
	tv              templates.Version // the built-in default template
	backend         *storage.Volume
}

// newEnv builds the services on a fresh schema with the built-in template
// installed. now nil is time.Now.
func newEnv(t *testing.T, renderer templates.Renderer, now func() time.Time) *env {
	t.Helper()
	ctx := t.Context()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, nil, nil)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	ring, err := storage.NewKeyring(key)
	must(t, err)
	vol, err := storage.OpenVolume(filepath.Join(t.TempDir(), "files"))
	must(t, err)
	t.Cleanup(func() { _ = vol.Close() })
	tvol, err := storage.OpenVolume(filepath.Join(t.TempDir(), "templates"))
	must(t, err)
	t.Cleanup(func() { _ = tvol.Close() })

	e := &env{db: pool, backend: vol}
	e.files = attachments.New(attachments.Options{DB: pool, Audit: rec, Keys: ring, Backend: vol, MaxBytes: 1 << 20})
	e.templates = templates.New(templates.Options{
		DB: pool, Audit: rec, Store: tvol, MaxBytes: 8 << 20, Locales: []string{"en", "de"}, Renderer: renderer,
		MaxBundleBytes: 64 << 20, InUse: reports.TemplateInUse(pool),
	})
	must(t, e.templates.InstallBuiltins(ctx))
	list, err := e.templates.List(ctx)
	must(t, err)
	for _, tpl := range list {
		if tpl.Builtin && tpl.Name == "default" {
			e.tv = tpl.Versions[0]
		}
	}
	if e.tv.ID.IsZero() {
		t.Fatal("the built-in default template is not installed")
	}
	opts := reports.Options{
		DB: pool, Audit: rec, Keys: audittest.Keyring(t), Files: e.files, Templates: e.templates,
		MaxBundleBytes: 64 << 20, Now: now,
	}
	if renderer != nil {
		opts.Renderer = renderer
	}
	e.svc, e.opts = reports.New(opts), opts
	e.worker = jobs.NewWorker(pool, jobs.Options{Backoff: func(int) time.Duration { return 0 }})
	e.worker.Handle(reports.JobKind, e.svc.Render)
	e.lifecycle = lifecycle.New(lifecycle.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t), Blobs: e.files})
	e.engagements = engagements.New(engagements.Options{DB: pool, Audit: rec, Locales: []string{"en", "de"}})
	e.findings = findings.New(findings.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t), Blobs: e.files})

	adaID := e.user(t, "ada@example.test", "Ada Admin", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", "Pete Tester", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", "Paul Other", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.paul = audit.Actor{UserID: paulID, Source: audit.SourceHTTP, ClientIP: "198.51.100.9"}
	e.all = scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)

	c, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(ctx, e.all, e.ada, clients.ClientInput{Name: "ACME Ltd"})
	must(t, err)
	g, err := e.engagements.Create(ctx, e.all, e.ada, engagements.NewEngagement{ClientID: c.ID, Name: "Web app test", OwnerID: peteID})
	must(t, err)
	e.eid = g.ID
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
	uid, err := id.New()
	must(t, err)
	must(t, store.New(e.db).CreateUser(t.Context(), store.CreateUserParams{ID: uid, Email: email, DisplayName: name, Role: string(role)}))
	return uid
}

// finding creates a finding and returns its ID; final finalizes it.
func (e *env) finding(t *testing.T, title string, final bool) id.ID {
	t.Helper()
	f, err := e.findings.Create(t.Context(), e.peteSc, e.pete, e.eid, findings.Input{Title: title, Severity: "high", Description: "Details of " + title + "."})
	must(t, err)
	if final {
		_, err = e.findings.ChangeStatus(t.Context(), e.peteSc, e.pete, e.eid, f.ID, f.Version, findings.StatusInput{Action: string(findings.ActionFinalize)})
		must(t, err)
	}
	return f.ID
}

// runJobs runs queued jobs until none is left.
func (e *env) runJobs(t *testing.T) {
	t.Helper()
	for range 50 {
		progressed, err := e.worker.RunOne(t.Context(), "test")
		must(t, err)
		if !progressed {
			return
		}
	}
	t.Fatal("the queue does not drain")
}

func (e *env) generate(t *testing.T, a audit.Actor, sc policy.InternalScope, o report.Options) reports.Version {
	t.Helper()
	v, err := e.svc.Generate(t.Context(), sc, a, e.eid, reports.GenerateInput{TemplateVersionID: e.tv.ID, Options: o})
	must(t, err)
	return v
}

func (e *env) get(t *testing.T, rid id.ID) reports.Version {
	t.Helper()
	v, err := e.svc.Get(t.Context(), e.all, e.eid, rid)
	must(t, err)
	return v
}

func (e *env) setReview(t *testing.T, on bool) {
	t.Helper()
	svc := settings.New(settings.Options{DB: e.db, Audit: audittest.New(t, e.db, nil, nil)})
	cur, err := svc.Get(t.Context())
	must(t, err)
	_, err = svc.Update(t.Context(), e.ada, cur.Version, settings.Input{ReviewRequired: on})
	must(t, err)
}

func (e *env) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	must(t, e.db.QueryRowContext(t.Context(), query, args...).Scan(&n))
	return n
}

func TestSummary(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()

	s, err := e.svc.GetSummary(ctx, e.peteSc, e.eid)
	must(t, err)
	if s.Version != 0 || s.Body != "" || s.UpdatedBy != nil || s.Doc.Type != "document" {
		t.Errorf("empty summary = %+v", s)
	}
	if _, err := e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 1, "x"); !errors.Is(err, reports.ErrVersionMismatch) {
		t.Errorf("save a missing summary at version 1 = %v", err)
	}
	const body = "We found **two** issues. <script>alert(1)</script>"
	s, err = e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 0, body)
	must(t, err)
	if s.Version != 1 || s.Body != body || s.UpdatedBy == nil || s.UpdatedBy.Name != "Pete Tester" || len(s.Doc.Children) == 0 {
		t.Errorf("saved summary = %+v", s)
	}
	if _, err := e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 0, "again"); !errors.Is(err, reports.ErrVersionMismatch) {
		t.Errorf("a second first save = %v", err)
	}
	s, err = e.svc.PutSummary(ctx, e.all, e.ada, e.eid, 1, "")
	must(t, err)
	if s.Version != 2 || s.Body != "" || s.UpdatedBy.ID != e.ada.UserID {
		t.Errorf("cleared summary = %+v", s)
	}
	var fe *reports.FieldError
	if _, err := e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 2, strings.Repeat("x", reports.MaxSummary+1)); !errors.As(err, &fe) || fe.Field != "summary" {
		t.Errorf("too long = %v", err)
	}
	// Outside the scope the engagement does not exist.
	if _, err := e.svc.GetSummary(ctx, e.paulSc, e.eid); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign read = %v", err)
	}
	if _, err := e.svc.PutSummary(ctx, e.paulSc, e.paul, e.eid, 2, "x"); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign save = %v", err)
	}
	// The text stays out of the audit log.
	ev, ok := audittest.Find(t, e.db, audit.ActionReportSummaryUpdate, audit.OutcomeSuccess)
	if !ok || ev.Details["length"] == "" {
		t.Errorf("summary event = %+v", ev)
	}
	for _, v := range ev.Details {
		if strings.Contains(v, "two") {
			t.Errorf("the audit event holds the text: %v", ev.Details)
		}
	}
}

func TestGenerateRenderFinalize(t *testing.T) {
	t.Parallel()
	fake := &fakeRenderer{}
	e := newEnv(t, fake, nil)
	ctx := t.Context()
	_, err := e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 0, "The application is **mostly** sound.")
	must(t, err)
	e.finding(t, "SQL injection", true)
	e.finding(t, "Draft finding", false)

	// Asking for a version: numbered, queued, in the engagement's locale.
	var fe *reports.FieldError
	if _, err := e.svc.Generate(ctx, e.peteSc, e.pete, e.eid, reports.GenerateInput{TemplateVersionID: e.eid}); !errors.As(err, &fe) ||
		fe.Reason != reports.ReasonUnknown {
		t.Errorf("unknown template version = %v", err)
	}
	if _, err := e.svc.Generate(ctx, e.paulSc, e.paul, e.eid, reports.GenerateInput{TemplateVersionID: e.tv.ID}); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign generate = %v", err)
	}
	v1 := e.generate(t, e.pete, e.peteSc, report.Options{})
	if v1.Number != 1 || v1.Status != reports.StatusPending || v1.JobState != jobs.StateQueued || v1.Locale != "en" ||
		v1.RequestedBy.ID != e.pete.UserID || v1.Template.VersionID != e.tv.ID || v1.Template.Name != "default" {
		t.Errorf("requested = %+v", v1)
	}
	// The job counts the findings: a pending version has no count and no
	// warnings, not zero of them.
	if v1.Findings != nil || len(v1.Warnings) != 0 {
		t.Errorf("pending version counts = %v, warnings %v", v1.Findings, v1.Warnings)
	}
	if _, err := e.svc.Open(ctx, e.peteSc, e.pete, e.eid, v1.ID); !errors.Is(err, reports.ErrNotReady) {
		t.Errorf("download of a pending version = %v", err)
	}
	if _, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version, reports.FinalizeInput{}); !errors.Is(err, reports.ErrNotReady) {
		t.Errorf("finalize a pending version = %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportGenerate, audit.OutcomeSuccess); !ok || ev.Details["number"] != "1" ||
		ev.Details["locale"] != "en" || ev.Details["job_id"] == "" {
		t.Errorf("generate event = %+v", ev)
	}

	// The job renders it.
	e.runJobs(t)
	v1 = e.get(t, v1.ID)
	if v1.Status != reports.StatusReady || v1.JobState != "" || len(v1.PDFSHA256) != 32 || len(v1.DataSHA256) != 32 || v1.PDFSize == 0 ||
		v1.Findings == nil || *v1.Findings != 2 || strings.Join(v1.Warnings, ",") != reports.WarnFindingsNotFinal {
		t.Fatalf("rendered = %+v", v1)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportRender, audit.OutcomeSuccess); !ok || ev.Source != audit.SourceJob ||
		ev.Details["pdf_sha256"] != hex.EncodeToString(v1.PDFSHA256) || ev.Details["data_sha256"] != hex.EncodeToString(v1.DataSHA256) {
		t.Errorf("render event = %+v", ev)
	}
	// Running the queue again renders nothing.
	calls := fake.count()
	e.runJobs(t)
	if fake.count() != calls {
		t.Error("a rendered version was rendered again")
	}

	// The PDF is an engagement file of purpose report, within the quota.
	d, err := e.svc.Open(ctx, e.peteSc, e.pete, e.eid, v1.ID)
	must(t, err)
	pdf, err := io.ReadAll(d)
	must(t, err)
	_ = d.Close()
	sum := sha256.Sum256(pdf)
	if !bytes.Equal(sum[:], v1.PDFSHA256) || d.Filename != "report-v1-en.pdf" || d.ContentType != "application/pdf" {
		t.Errorf("download = %q %s", d.Filename, d.ContentType)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM attachments WHERE engagement_id = ? AND purpose = 'report'", e.eid); n != 1 {
		t.Errorf("%d report files", n)
	}
	if _, err := e.svc.Open(ctx, e.paulSc, e.paul, e.eid, v1.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign download = %v", err)
	}
	// The template version is in use now.
	list, err := e.templates.List(ctx)
	must(t, err)
	for _, tpl := range list {
		for _, tv := range tpl.Versions {
			if tv.ID == e.tv.ID && !tv.InUse {
				t.Error("the template version is not marked in use")
			}
		}
	}

	// Only final findings: another version with other data.
	v2 := e.generate(t, e.pete, e.peteSc, report.Options{FinalFindingsOnly: true, IncludeCWE: true})
	e.runJobs(t)
	v2 = e.get(t, v2.ID)
	if v2.Number != 2 || v2.Status != reports.StatusReady || v2.Findings == nil || *v2.Findings != 1 || len(v2.Warnings) != 0 ||
		!v2.Options.FinalFindingsOnly || !v2.Options.IncludeCWE || v1.Options.IncludeCWE || bytes.Equal(v2.DataSHA256, v1.DataSHA256) {
		t.Errorf("final findings only = %+v", v2)
	}

	// The locale is fixed once a version exists.
	g, err := e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	if _, err := e.engagements.Update(ctx, e.all, e.ada, e.eid, g.Version, engagements.Update{
		Name: g.Name, ReportLocale: "de", OwnerID: g.Owner.ID,
	}); !errors.Is(err, engagements.ErrLocaleLocked) {
		t.Errorf("locale change = %v", err)
	}

	// Finalizing: the warnings exactly, with a reason.
	var we *reports.WarningsError
	if _, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version, reports.FinalizeInput{}); !errors.As(err, &we) ||
		strings.Join(we.Warnings, ",") != reports.WarnFindingsNotFinal {
		t.Fatalf("finalize without acknowledgement = %v", err)
	}
	ack := []string{reports.WarnFindingsNotFinal}
	if _, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version, reports.FinalizeInput{Acknowledge: ack}); !errors.As(err, &fe) ||
		fe.Field != "reason" {
		t.Fatalf("finalize without reason = %v", err)
	}
	if _, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version+1, reports.FinalizeInput{}); !errors.Is(err, reports.ErrVersionMismatch) {
		t.Errorf("stale finalize = %v", err)
	}
	const reason = "The draft is an informational note the client asked for"
	v1, err = e.svc.Finalize(ctx, e.peteSc, e.pete, e.eid, v1.ID, v1.Version, reports.FinalizeInput{Acknowledge: ack, Reason: reason})
	must(t, err)
	if !v1.Final() || v1.Finalized.By.ID != e.pete.UserID || v1.Approved {
		t.Errorf("finalized = %+v", v1)
	}
	tl, err := e.lifecycle.Timeline(ctx, e.peteSc, e.eid)
	must(t, err)
	if len(tl) == 0 || tl[0].Kind != lifecycle.KindReportFinal || tl[0].Report == nil || tl[0].Report.Number != 1 ||
		tl[0].Reason != reason || strings.Join(tl[0].Warnings, ",") != reports.WarnFindingsNotFinal {
		t.Errorf("timeline = %+v", tl)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportFinalize, audit.OutcomeSuccess); !ok || ev.Details["reason_mac"] == "" ||
		ev.Details["approved"] != "false" || strings.Contains(ev.Details["reason_mac"], "informational") {
		t.Errorf("finalize event = %+v", ev)
	}

	// A final version stays.
	if _, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v1.ID, v1.Version, reports.FinalizeInput{}); !errors.Is(err, reports.ErrFinal) {
		t.Errorf("finalize twice = %v", err)
	}
	if err := e.svc.Delete(ctx, e.all, e.ada, e.eid, v1.ID); !errors.Is(err, reports.ErrFinal) {
		t.Errorf("delete a final version = %v", err)
	}
	if _, err := e.db.ExecContext(ctx, "UPDATE report_versions SET pdf_sha256 = NULL WHERE id = ?", v1.ID); err == nil {
		t.Error("the database lets a ready version lose its hash")
	}
	// The trigger refuses every change of a final version, also one the
	// CHECKs allow: another hash, another PDF, no longer final.
	for _, stmt := range []string{
		"UPDATE report_versions SET pdf_sha256 = UNHEX(REPEAT('00', 32)) WHERE id = ?",
		"UPDATE report_versions SET data_sha256 = pdf_sha256 WHERE id = ?",
		"UPDATE report_versions SET finalized_at = NULL, finalized_by = NULL WHERE id = ?",
		"UPDATE report_versions SET findings = findings + 1 WHERE id = ?",
	} {
		_, err := e.db.ExecContext(ctx, stmt, v1.ID)
		if err == nil || !strings.Contains(err.Error(), "a final report version cannot change") {
			t.Errorf("%s: %v", stmt, err)
		}
	}

	// A version that is not final goes, with its PDF.
	if err := e.svc.Delete(ctx, e.paulSc, e.paul, e.eid, v2.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("foreign delete = %v", err)
	}
	must(t, e.svc.Delete(ctx, e.peteSc, e.pete, e.eid, v2.ID))
	if _, err := e.svc.Get(ctx, e.all, e.eid, v2.ID); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("deleted version = %v", err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM attachments WHERE engagement_id = ? AND purpose = 'report'", e.eid); n != 1 {
		t.Errorf("%d report files after the delete", n)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportDelete, audit.OutcomeSuccess); !ok || ev.Details["number"] != "2" || ev.Details["file_id"] == "" {
		t.Errorf("delete event = %+v", ev)
	}
	list2, err := e.svc.List(ctx, e.peteSc, e.eid)
	must(t, err)
	if len(list2) != 1 || list2[0].ID != v1.ID {
		t.Errorf("list = %+v", list2)
	}
	// The next number is not reused.
	v3 := e.generate(t, e.pete, e.peteSc, report.Options{})
	if v3.Number != 3 {
		t.Errorf("next number = %d", v3.Number)
	}

	// A final report version satisfies the Delivered precondition; its
	// publication is asked for next (TestDelivery).
	_, err = e.db.ExecContext(ctx, "UPDATE engagements SET state = 'reporting' WHERE id = ?", e.eid)
	must(t, err)
	g, err = e.engagements.Get(ctx, e.peteSc, e.eid)
	must(t, err)
	var lwe *lifecycle.WarningsError
	err = e.lifecycle.Transition(ctx, e.peteSc, e.pete, e.eid, g.Version, lifecycle.TransitionInput{To: "delivered"})
	if !errors.As(err, &lwe) || strings.Join(lwe.Warnings, ",") != "findings.not_final,report.not_published" {
		t.Errorf("delivery = %v", err)
	}
}

func TestReview(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	e.finding(t, "SQL injection", true)
	e.setReview(t, true)
	v := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v = e.get(t, v.ID)

	if _, err := e.svc.Finalize(ctx, e.peteSc, e.pete, e.eid, v.ID, v.Version, reports.FinalizeInput{}); !errors.Is(err, reports.ErrApproverIsRequester) {
		t.Fatalf("the requester approves = %v", err)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportFinalize, audit.OutcomeDenied); !ok || ev.Details["reason"] != "approver_is_requester" {
		t.Errorf("denied event = %+v", ev)
	}
	v, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v.ID, v.Version, reports.FinalizeInput{})
	must(t, err)
	if !v.Approved || v.Finalized.By.ID != e.ada.UserID {
		t.Errorf("approved = %+v", v)
	}
	// Without warnings the finalization is in the audit log, the timeline
	// records it all the same.
	tl, err := e.lifecycle.Timeline(ctx, e.all, e.eid)
	must(t, err)
	if len(tl) == 0 || tl[0].Kind != lifecycle.KindReportFinal || tl[0].Actor.ID != e.ada.UserID {
		t.Errorf("timeline = %+v", tl)
	}
}

// TestScopeAndScoreChecks: a version warns about findings whose affected
// asset the scope no longer covers and about stored CVSS scores the current
// code would compute differently.
func TestScopeAndScoreChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	scopes := scope.New(scope.Options{DB: e.db, Audit: audittest.New(t, e.db, nil, nil)})
	item, err := scopes.Create(ctx, e.peteSc, e.pete, e.eid, scope.Input{Type: "domain", Value: "app.example.com", InScope: true})
	must(t, err)
	f, err := e.findings.Create(ctx, e.peteSc, e.pete, e.eid, findings.Input{
		Title: "Stored XSS", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Description: "In the comments.",
		Assets: []findings.AssetInput{{Type: "domain", Value: "app.example.com"}},
	})
	must(t, err)

	// In scope and freshly scored: no warning.
	v := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	if v = e.get(t, v.ID); !slices.Equal(v.Warnings, []string{reports.WarnFindingsNotFinal}) {
		t.Fatalf("clean version warnings = %v", v.Warnings)
	}

	// The scope changes and the stored score no longer matches the code
	// (simulated by changing the stored score).
	must(t, scopes.Delete(ctx, e.peteSc, e.pete, e.eid, item.ID, item.Version))
	_, err = e.db.ExecContext(ctx, "UPDATE findings SET cvss_tenths = cvss_tenths - 1 WHERE id = ?", f.ID)
	must(t, err)
	v = e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v = e.get(t, v.ID)
	want := []string{reports.WarnAssetsOutOfScope, reports.WarnCVSSStale, reports.WarnFindingsNotFinal}
	if !slices.Equal(v.Warnings, want) {
		t.Fatalf("warnings = %v, want %v", v.Warnings, want)
	}
	// The report still shows the stored score; the warning says it is old.
	_, err = e.svc.Finalize(ctx, e.all, e.ada, e.eid, v.ID, v.Version, reports.FinalizeInput{})
	var we *reports.WarningsError
	if !errors.As(err, &we) || !slices.Equal(we.Warnings, want) {
		t.Fatalf("finalize without acknowledging = %v", err)
	}
	v, err = e.svc.Finalize(ctx, e.all, e.ada, e.eid, v.ID, v.Version, reports.FinalizeInput{
		Acknowledge: want, Reason: "Scope narrowed after testing; score kept as delivered",
	})
	must(t, err)
	if !v.Final() {
		t.Errorf("not final: %+v", v)
	}
}

func TestFailures(t *testing.T) {
	t.Parallel()
	fake := &fakeRenderer{}
	e := newEnv(t, fake, nil)
	ctx := t.Context()

	// A template that does not compile fails for good, with Typst's
	// messages kept on the version.
	before := fake.set(&render.Error{Code: render.CodeCompileError, Diagnostics: "error: unknown variable: oops"})
	v := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v = e.get(t, v.ID)
	if v.Status != reports.StatusFailed || v.ErrorCode != render.CodeCompileError || !strings.Contains(v.Diagnostics, "oops") ||
		v.Findings != nil || len(v.Warnings) != 0 ||
		fake.count() != before+1 || len(v.PDFSHA256) != 0 {
		t.Errorf("compile error = %+v (%d calls)", v, fake.count()-before)
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionReportRender, audit.OutcomeFailure); !ok || ev.Details["code"] != render.CodeCompileError {
		t.Errorf("failure event = %+v", ev)
	}
	if _, err := e.svc.Finalize(ctx, e.all, e.ada, e.eid, v.ID, v.Version, reports.FinalizeInput{}); !errors.Is(err, reports.ErrNotReady) {
		t.Errorf("finalize a failed version = %v", err)
	}
	must(t, e.svc.Delete(ctx, e.peteSc, e.pete, e.eid, v.ID))

	// A busy renderer is retried, then the job gives up: the version shows
	// the job's code.
	before = fake.set(&render.Error{Code: render.CodeBusy})
	v = e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v = e.get(t, v.ID)
	if v.Status != reports.StatusFailed || v.ErrorCode != "render."+render.CodeBusy || fake.count() != before+3 {
		t.Errorf("busy = %+v (%d calls)", v, fake.count()-before)
	}
	must(t, e.svc.Delete(ctx, e.peteSc, e.pete, e.eid, v.ID))

	// At most MaxUnfinished versions wait; a deleted one is not rendered.
	before = fake.set(nil)
	var waiting []reports.Version
	for range reports.MaxUnfinished {
		waiting = append(waiting, e.generate(t, e.pete, e.peteSc, report.Options{}))
	}
	if _, err := e.svc.Generate(ctx, e.peteSc, e.pete, e.eid, reports.GenerateInput{TemplateVersionID: e.tv.ID}); !errors.Is(err, reports.ErrBusy) {
		t.Errorf("one more = %v", err)
	}
	must(t, e.svc.Delete(ctx, e.peteSc, e.pete, e.eid, waiting[0].ID))
	e.runJobs(t)
	if fake.count() != before+reports.MaxUnfinished-1 {
		t.Errorf("%d renders for %d waiting versions", fake.count()-before, reports.MaxUnfinished-1)
	}

	// A job whose version vanished from under it (abandoned) shows failed.
	v = e.generate(t, e.pete, e.peteSc, report.Options{})
	_, err := e.db.ExecContext(ctx, "UPDATE jobs SET state = 'failed', error_code = 'abandoned', finished_at = NOW(6) WHERE kind = ? AND state = 'queued'", reports.JobKind)
	must(t, err)
	if v = e.get(t, v.ID); v.Status != reports.StatusFailed || v.ErrorCode != jobs.CodeAbandoned {
		t.Errorf("abandoned = %+v", v)
	}

	// Without a renderer nothing can be requested.
	none := reports.New(reports.Options{DB: e.db, Audit: audittest.New(t, e.db, nil, nil), Files: e.files, Templates: e.templates})
	if _, err := none.Generate(ctx, e.peteSc, e.pete, e.eid, reports.GenerateInput{TemplateVersionID: e.tv.ID}); !errors.Is(err, reports.ErrNoRenderer) ||
		none.RendererAvailable() {
		t.Errorf("no renderer = %v", err)
	}
}

func TestPurgeRemovesReports(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &fakeRenderer{}, nil)
	ctx := t.Context()
	_, err := e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 0, "Summary")
	must(t, err)
	v := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	v = e.get(t, v.ID)
	_, err = e.svc.Finalize(ctx, e.all, e.ada, e.eid, v.ID, v.Version, reports.FinalizeInput{})
	must(t, err)
	e.generate(t, e.pete, e.peteSc, report.Options{}) // still pending at the purge

	_, err = e.db.ExecContext(ctx, "UPDATE engagements SET state = 'cancelled' WHERE id = ?", e.eid)
	must(t, err)
	g, err := e.engagements.Get(ctx, e.all, e.eid)
	must(t, err)
	must(t, e.lifecycle.Purge(ctx, e.all, e.ada, e.eid, g.Version, g.Name))

	for _, table := range []string{"report_versions", "report_summaries", "attachments"} {
		if n := e.count(t, "SELECT COUNT(*) FROM "+table+" WHERE engagement_id = ?", e.eid); n != 0 {
			t.Errorf("%d rows of %s after the purge", n, table)
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementPurge, audit.OutcomeSuccess); !ok || ev.Details["report_versions_deleted"] != "2" {
		t.Errorf("purge event = %+v", ev)
	}
	// The pending job finds nothing to do; the tombstone has no reports.
	e.runJobs(t)
	if _, err := e.svc.List(ctx, e.all, e.eid); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("list after the purge = %v", err)
	}
}

// TestReproducible is the acceptance test: the same input and
// template version give the same data and the same PDF, rendered by the
// pinned Typst exactly as in production.
func TestReproducible(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 19, 10, 30, 0, 0, time.UTC)
	e := newEnv(t, rendertest.Client(t, 64<<20), func() time.Time { return at })
	ctx := t.Context()
	_, err := e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 0, "Overall the *application* is sound. #eval(\"1+1\")")
	must(t, err)
	e.finding(t, "SQL injection", true)

	a := e.generate(t, e.pete, e.peteSc, report.Options{})
	b := e.generate(t, e.ada, e.all, report.Options{})
	e.runJobs(t)
	a, b = e.get(t, a.ID), e.get(t, b.ID)
	if a.Status != reports.StatusReady || b.Status != reports.StatusReady {
		t.Fatalf("statuses %s (%s %s) and %s (%s %s)", a.Status, a.ErrorCode, a.Diagnostics, b.Status, b.ErrorCode, b.Diagnostics)
	}
	if !bytes.Equal(a.DataSHA256, b.DataSHA256) || !bytes.Equal(a.PDFSHA256, b.PDFSHA256) {
		t.Errorf("same input, different output: data %x / %x, pdf %x / %x", a.DataSHA256, b.DataSHA256, a.PDFSHA256, b.PDFSHA256)
	}
	d, err := e.svc.Open(ctx, e.peteSc, e.pete, e.eid, a.ID)
	must(t, err)
	pdf, err := io.ReadAll(d)
	must(t, err)
	_ = d.Close()
	text, err := pdftext.Text(pdf)
	must(t, err)
	// The written summary is in the report, as text.
	if !strings.Contains(text, "Overall the application is sound.") || !strings.Contains(text, `#eval("1+1")`) ||
		!strings.Contains(text, "SQL injection") {
		t.Errorf("the PDF text lacks the summary or the finding:\n%s", text)
	}

	// Another input, another data hash.
	_, err = e.svc.PutSummary(ctx, e.peteSc, e.pete, e.eid, 1, "Changed.")
	must(t, err)
	c := e.generate(t, e.pete, e.peteSc, report.Options{})
	e.runJobs(t)
	if c = e.get(t, c.ID); c.Status != reports.StatusReady || bytes.Equal(c.DataSHA256, a.DataSHA256) {
		t.Errorf("changed summary = %+v", c)
	}
}
