//go:build integration

package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/backup"
	"github.com/synt0x-lab/pentmax/internal/checklist"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/diskmon"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mail/mailtest"
	"github.com/synt0x-lab/pentmax/internal/portal"
	"github.com/synt0x-lab/pentmax/internal/pwreset"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/remediation"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/reports"
	"github.com/synt0x-lab/pentmax/internal/retest"
	"github.com/synt0x-lab/pentmax/internal/roe"
	"github.com/synt0x-lab/pentmax/internal/sarif"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/search"
	"github.com/synt0x-lab/pentmax/internal/session"
	"github.com/synt0x-lab/pentmax/internal/settings"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/templates"
	"github.com/synt0x-lab/pentmax/internal/toolimport"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
	"github.com/synt0x-lab/pentmax/internal/vault"
)

// stackRenderer stands in for the renderer: report versions only need a
// PDF, and a DOCX that passes the output check, to exist.
type stackRenderer struct{}

func (stackRenderer) Render(_ context.Context, b render.Bundle, _ render.Params, dst io.Writer) (render.Result, error) {
	out := []byte("%PDF-1.7 stack")
	if b.Format == render.FormatDOCX {
		out = stackDOCX()
	}
	n, err := dst.Write(out)
	return render.Result{Bytes: int64(n)}, err
}

func (stackRenderer) SelfTestRun(context.Context) (render.SelfTest, error) {
	return render.SelfTest{Bytes: 1}, nil
}

// stackDOCX is the smallest DOCX pentmax stores: a main document and core
// properties with Pandoc's sandbox dates.
func stackDOCX() []byte {
	parts := [][2]string{
		{"[Content_Types].xml", `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/></Types>`},
		{"_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
			`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>` +
			`</Relationships>`},
		{"word/document.xml", `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>`},
		{"docProps/core.xml", `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" ` +
			`xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
			`<dcterms:created xsi:type="dcterms:W3CDTF">1970-01-01T00:00:00Z</dcterms:created>` +
			`<dcterms:modified xsi:type="dcterms:W3CDTF">1970-01-01T00:00:00Z</dcterms:modified></cp:coreProperties>`},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		w, _ := zw.Create(p[0])
		_, _ = w.Write([]byte(p[1]))
	}
	_ = zw.Close()
	return buf.Bytes()
}

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

// stack is the server wired with the real services on a real database, as
// cmd/pentmax/serve.go wires it.
type stack struct {
	srv          *Server
	opts         Options // of srv
	db           *sql.DB
	admin, pete  string // session tokens
	adminID      id.ID
	peteID, paul id.ID
	templateID   id.ID
	// checklistTemplate is a checklist template with two items.
	checklistTemplate id.ID
	png               []byte
	// reportTemplate is the built-in template version report versions use;
	// worker renders them.
	reportTemplate id.ID
	worker         *jobs.Worker
	sessions       *session.Manager
}

func newStack(t *testing.T) *stack {
	t.Helper()
	return newStackOn(t, mysqlServer.AppDB(t))
}

// newStackOn is newStack with the given pool of an empty, migrated schema, and
// with changed options of the server.
func newStackOn(t *testing.T, pool *sql.DB, change ...func(*Options)) *stack {
	t.Helper()
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	backend, err := storage.OpenVolume(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	fileKeys, err := storage.NewKeyring(k)
	if err != nil {
		t.Fatal(err)
	}
	keys := audittest.Keyring(t)
	files := attachments.New(attachments.Options{
		DB: pool, Audit: rec, Keys: fileKeys, Backend: backend, MaxBytes: 1 << 20, Quota: 1 << 30,
	})
	sessions := session.NewManager(pool, session.Config{IdleTimeout: 3600e9, AbsoluteTimeout: 7200e9}, nil)
	s := &stack{db: pool, sessions: sessions}
	// Without the lockout, TestHardenx could not see whether it tells that an
	// account exists.
	limits := config.Default().Auth
	authn := auth.NewService(auth.Options{
		DB: pool, Hasher: auth.NewHasher(), Sessions: sessions, Audit: rec,
		Throttle: auth.ThrottleConfig{
			MaxFailures: limits.LoginMaxFailures, Lockout: limits.LoginLockout, LockoutMax: limits.LoginLockoutMax,
		},
	})
	tvol, err := storage.OpenVolume(filepath.Join(t.TempDir(), "templates"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tvol.Close() })
	reportTemplates := templates.New(templates.Options{
		DB: pool, Audit: rec, Store: tvol, MaxBytes: 8 << 20, Locales: []string{"en"}, MaxBundleBytes: 64 << 20,
		InUse: reports.TemplateInUse(pool),
	})
	if err := reportTemplates.InstallBuiltins(t.Context()); err != nil {
		t.Fatal(err)
	}
	list, err := reportTemplates.List(t.Context())
	if err != nil || len(list) == 0 {
		t.Fatalf("report templates = %v %v", list, err)
	}
	s.reportTemplate = list[0].Versions[0].ID
	reportAdmin := reports.New(reports.Options{
		DB: pool, Audit: rec, Keys: keys, Files: files, Templates: reportTemplates, Renderer: stackRenderer{}, MaxBundleBytes: 64 << 20,
	})
	s.worker = jobs.NewWorker(pool, jobs.Options{})
	s.worker.Handle(reports.JobKind, reportAdmin.Render)
	s.opts = Options{
		ReportTemplates: reportTemplates,
		Reports:         reportAdmin,
		Sessions:        sessions,
		Tokens: apitoken.New(apitoken.Options{DB: pool, Audit: rec, Config: apitoken.Config{
			DefaultLifetime: 30 * 24 * time.Hour, MaxLifetime: 90 * 24 * time.Hour, MaxPerUser: 20,
		}}),
		Users:          useradmin.New(useradmin.Options{DB: pool, Auth: authn, Audit: rec}),
		Clients:        clients.New(clients.Options{DB: pool, Audit: rec}),
		Engagements:    engagements.New(engagements.Options{DB: pool, Audit: rec}),
		Scope:          scope.New(scope.Options{DB: pool, Audit: rec}),
		Files:          files,
		Evidence:       files,
		Rules:          roe.New(roe.Options{DB: pool, Audit: rec, Blobs: files}),
		Lifecycle:      lifecycle.New(lifecycle.Options{DB: pool, Audit: rec, Keys: keys, Blobs: files}),
		Findings:       findings.New(findings.Options{DB: pool, Audit: rec, Keys: keys, Blobs: files}),
		Sarif:          sarif.New(sarif.ServiceOptions{DB: pool, Audit: rec, Version: "test"}),
		Library:        library.New(library.Options{DB: pool, Audit: rec}),
		Settings:       settings.New(settings.Options{DB: pool, Audit: rec}),
		Questionnaires: questionnaire.New(questionnaire.Options{DB: pool, Audit: rec}),
		Vault:          vault.New(vault.Options{DB: pool, Audit: rec, Keys: stackVaultKeys(t)}),
		Remediation:    remediation.New(remediation.Options{DB: pool, Audit: rec, Keys: keys}),
		Retests:        retest.New(retest.Options{DB: pool, Audit: rec, Keys: keys}),
		Imports: toolimport.New(toolimport.Options{
			DB: pool, Audit: rec, Findings: findings.New(findings.Options{DB: pool, Audit: rec, Keys: keys, Blobs: files}),
			MaxBytes: 1 << 20,
		}),
		Checklists: checklist.New(checklist.Options{DB: pool, Audit: rec}),
		Search:     search.New(pool),
		Portal: portal.New(portal.Options{
			DB: pool, Audit: rec, Auth: authn, Sessions: sessions, TTL: time.Hour,
		}),
		SPA: testSPA(),
		// Every route is called many times by one portal account; the limit
		// itself is tested in portallimit_test.go.
		PortalRate: LoginRate{Limit: 10000, Window: time.Minute},

		Auth:          authn,
		AuditAnchor:   rec,
		Disk:          diskmon.New(diskmon.Options{DB: pool}),
		Backup:        backup.NewMonitor(backup.MonitorOptions{DB: pool}),
		Renderer:      stackRenderer{},
		PasswordReset: pwreset.New(pwreset.Options{DB: pool, Audit: rec, Auth: authn, Mail: mailtest.New(t, pool, &mailtest.Outbox{}), TTL: time.Hour}),
	}
	for _, f := range change {
		f(&s.opts)
	}
	s.srv = New(config.Default().Server, slog.New(slog.DiscardHandler), s.opts)

	user := func(email string, role identity.Role) (id.ID, string) {
		uid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		q := store.New(pool)
		if err := q.CreateUser(t.Context(), store.CreateUserParams{
			ID: uid, Email: email, DisplayName: strings.Split(email, "@")[0], Role: string(role),
		}); err != nil {
			t.Fatal(err)
		}
		dbtest.AddMFAFactor(t, pool, uid)
		token, err := sessions.Create(t.Context(), q, uid, session.Full(time.Now()), session.Meta{ClientIP: "198.51.100.1"})
		if err != nil {
			t.Fatal(err)
		}
		return uid, token
	}
	s.adminID, s.admin = user("ada@example.test", identity.RoleAdmin)
	s.peteID, s.pete = user("pete@example.test", identity.RolePentester)
	s.paul, _ = user("paul@example.test", identity.RolePentester)

	var b bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(1, 1, color.RGBA{R: 255, A: 255})
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	s.png = b.Bytes()

	s.templateID = s.created(t, s.admin, "/api/internal/library/templates",
		`{"title":"Generic XSS","severity":"medium"}`)
	s.checklistTemplate = s.created(t, s.admin, "/api/internal/checklist-templates",
		`{"name":"Web","sections":[{"title":"Auth","items":[{"title":"Login"},{"title":"Logout","guidance":"**Check** it."}]}]}`)
	return s
}

// do sends one request through the full handler chain.
func (s *stack) do(t *testing.T, token, method, target, contentType string, body []byte, ifMatch string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, bytes.NewReader(body))
	if len(body) > 0 {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	withCookie(token)(req)
	rec := httptest.NewRecorder()
	s.srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// created sends a creating request that must succeed and returns the "id"
// of the response.
func (s *stack) created(t *testing.T, token, target, body string) id.ID {
	t.Helper()
	return s.createdRaw(t, token, target, "", []byte(body))
}

// createdRaw is created with a body of the given content type.
func (s *stack) createdRaw(t *testing.T, token, target, contentType string, body []byte) id.ID {
	t.Helper()
	code, out := s.do(t, token, http.MethodPost, target, contentType, body, "")
	if code != http.StatusCreated {
		t.Fatalf("POST %s = %d: %s", target, code, out)
	}
	var v struct {
		ID id.ID `json:"id"`
	}
	if err := json.Unmarshal(out, &v); err != nil || v.ID.IsZero() {
		t.Fatalf("POST %s: no id in %s (%v)", target, out, err)
	}
	return v.ID
}

// graph is an engagement with one object of every engagement-bound kind,
// named by the path parameters that address them.
type graph map[string]id.ID

// newGraph creates a client and an engagement of it owned (and so
// assigned) by owner, created by the admin, with one object of each kind.
// The comment is written by commenter (a session token), so that the owner
// may delete it.
func (s *stack) newGraph(t *testing.T, owner id.ID, commenter string) graph {
	t.Helper()
	g := graph{}
	g["clientId"] = s.created(t, s.admin, "/api/internal/clients",
		fmt.Sprintf(`{"name":"Client %s"}`, mustNewID(t)))
	g["id"] = s.created(t, s.admin, "/api/internal/engagements",
		fmt.Sprintf(`{"client_id":%q,"name":"Web","owner_id":%q}`, g["clientId"], owner))
	base := "/api/internal/engagements/" + g["id"].String()
	// Covers the finding fixture's asset, but is not the target the scope
	// fixtures add (10.0.0.1).
	g["itemId"] = s.created(t, s.admin, base+"/scope", `{"type":"cidr","value":"10.0.0.0/24","in_scope":true}`)
	g["fileId"] = s.createdRaw(t, s.admin, base+"/files?filename=notes.txt",
		"application/octet-stream", []byte("notes"))
	g["authorizationId"] = s.created(t, s.admin, base+"/authorizations", authorizationBody)
	g["documentId"] = s.createdRaw(t, s.admin,
		base+"/authorizations/"+g["authorizationId"].String()+"/documents?filename=signed.pdf",
		"application/octet-stream", []byte("%PDF-1.4"))
	g["windowId"] = s.created(t, s.admin, base+"/testing-windows", windowBody)
	g["contactId"] = s.created(t, s.admin, base+"/emergency-contacts", contactBody)
	g["findingId"] = s.created(t, s.admin, base+"/findings", findingBody)
	fbase := base + "/findings/" + g["findingId"].String()
	g["evidenceId"] = s.createdRaw(t, s.admin, fbase+"/evidence?filename=shot.png",
		"application/octet-stream", s.png)
	g["commentId"] = s.created(t, commenter, fbase+"/comments", `{"body":"Please check."}`)
	// A round in progress with the finding, written directly (a round needs a
	// published finding), and evidence of its result.
	g["retestId"] = s.insertRetest(t, g["id"], g["findingId"])
	g["retestEvidenceId"] = s.createdRaw(t, s.admin,
		base+"/retests/"+g["retestId"].String()+"/findings/"+g["findingId"].String()+"/evidence?filename=shot.png",
		"application/octet-stream", s.png)
	g["reportId"] = s.readyReport(t, base)
	// Submitted, so that it can be returned and converted; the engagement is
	// a draft, where nothing can be sent.
	g["questionnaireId"] = s.insertQuestionnaire(t, g["id"], true)
	// A draft takes no vault entries: the entry is recorded in scoping.
	s.setState(t, g["id"], "scoping")
	g["entryId"] = s.created(t, s.admin, base+"/vault", `{"label":"App","kind":"password","secret":"s3cret"}`)
	s.setState(t, g["id"], "draft")
	g["importId"] = s.createdImport(t, base)
	g["checklistId"], g["checklistItemId"] = s.createdChecklist(t, base)
	return g
}

// createdChecklist starts a checklist of the engagement at base and returns
// it with its first item.
func (s *stack) createdChecklist(t *testing.T, base string) (id.ID, id.ID) {
	t.Helper()
	code, out := s.do(t, s.admin, http.MethodPost, base+"/checklists", "",
		[]byte(`{"template_id":"`+s.checklistTemplate.String()+`"}`), "")
	var v struct {
		ID    id.ID `json:"id"`
		Items []struct {
			ID id.ID `json:"id"`
		} `json:"items"`
	}
	if code != http.StatusCreated || json.Unmarshal(out, &v) != nil || len(v.Items) != 2 {
		t.Fatalf("POST %s/checklists = %d: %s", base, code, out)
	}
	return v.ID, v.Items[0].ID
}

// stackNmap is an Nmap file with one host: an import with one scope
// suggestion and no findings.
const stackNmap = `<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/>` +
	`<address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/></port></ports>` +
	`</host></nmaprun>`

// createdImport reads stackNmap into an import of the engagement at base.
func (s *stack) createdImport(t *testing.T, base string) id.ID {
	t.Helper()
	code, out := s.do(t, s.admin, http.MethodPost, base+"/imports?filename=scan.xml", "application/octet-stream", []byte(stackNmap), "")
	var v struct {
		Import struct {
			ID id.ID `json:"id"`
		} `json:"import"`
	}
	if code != http.StatusCreated || json.Unmarshal(out, &v) != nil || v.Import.ID.IsZero() {
		t.Fatalf("POST %s/imports = %d: %s", base, code, out)
	}
	return v.Import.ID
}

// insertRetest writes a round in progress of engagement eid with finding
// fid directly, bypassing the publication and state rules. Its version is 1.
func (s *stack) insertRetest(t *testing.T, eid, fid id.ID) id.ID {
	t.Helper()
	rid := mustNewID(t)
	if _, err := s.db.ExecContext(t.Context(), `INSERT INTO retests
		(id, engagement_id, number, state, note, requested_by, requested_via, requested_at, started_by, started_at, close_reason)
		VALUES (?, ?, 1, 'in_progress', '', ?, 'internal', NOW(6), ?, NOW(6), '')`, rid, eid, s.adminID, s.adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(t.Context(), `INSERT INTO retest_findings (retest_id, finding_id, engagement_id, prev_status, note, doc)
		VALUES (?, ?, ?, 'open', '', CAST('null' AS JSON))`, rid, fid, eid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(t.Context(), `UPDATE engagements SET last_retest_number = 1 WHERE id = ?`, eid); err != nil {
		t.Fatal(err)
	}
	return rid
}

// setState moves an engagement into a state directly (fixtures).
func (s *stack) setState(t *testing.T, eid id.ID, state string) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), "UPDATE engagements SET state = ? WHERE id = ?", state, eid); err != nil {
		t.Fatal(err)
	}
}

// readyReport asks for a report version with a DOCX as the admin and
// renders it. It includes the draft findings: the graph's finding is one,
// and the portal shows the findings of published versions.
func (s *stack) readyReport(t *testing.T, base string) id.ID {
	t.Helper()
	code, out := s.do(t, s.admin, http.MethodPost, base+"/reports", "",
		[]byte(`{"template_version_id":"`+s.reportTemplate.String()+`","docx":true,"final_findings_only":false}`), "")
	var v struct {
		ID id.ID `json:"id"`
	}
	if code != http.StatusAccepted || json.Unmarshal(out, &v) != nil {
		t.Fatalf("POST %s/reports = %d: %s", base, code, out)
	}
	// Parallel subtests share the queue: run jobs until this one is done.
	for range 200 {
		var status string
		if err := s.db.QueryRowContext(t.Context(), "SELECT status FROM report_versions WHERE id = ?", v.ID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status == reports.StatusReady {
			return v.ID
		}
		if status != reports.StatusPending {
			t.Fatalf("report version %s", status)
		}
		progressed, err := s.worker.RunOne(t.Context(), "stack")
		if err != nil {
			t.Fatal(err)
		}
		if !progressed {
			time.Sleep(20 * time.Millisecond)
		}
	}
	t.Fatal("the report version was not rendered")
	return id.ID{}
}

func mustNewID(t *testing.T) id.ID {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// missingGraph has a fresh ID for every parameter.
func missingGraph(t *testing.T, like graph) graph {
	t.Helper()
	g := graph{}
	for k := range like {
		g[k] = mustNewID(t)
	}
	return g
}

// paramKey maps a path parameter to the graph key: {id} of a client route
// is the client, {fileId} below an authorization is a document.
func paramKey(path, param string) string {
	switch {
	case param == "id" && strings.HasPrefix(path, "/api/internal/clients/"):
		return "clientId"
	case param == "fileId" && strings.Contains(path, "/documents/"):
		return "documentId"
	case param == "evidenceId" && strings.Contains(path, "/retests/"):
		return "retestEvidenceId"
	case param == "itemId" && strings.Contains(path, "/checklists/"):
		return "checklistItemId"
	}
	return param
}

// stackRequest is a scoped route's request whose path parameters and body
// placeholders (like {evidenceId}) are filled from graphs.
type stackRequest struct {
	method, path string
	fx           scopedFixture
	raw          []byte
}

// stackBodies replace the fixture bodies of the fake-service test where
// the real services need real objects or real content.
func (s *stack) stackBodies() map[string][]byte {
	return map[string][]byte{
		"POST /api/internal/engagements/{id}/findings/from-template":             []byte(`{"template_id":"` + s.templateID.String() + `"}`),
		"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/order": []byte(`{"order":["{evidenceId}"]}`),
		patternEvidenceUpload:                            s.png,
		patternRetestEvidenceUpload:                      s.png,
		patternImportUpload:                              []byte(stackNmap),
		"POST /api/internal/engagements/{id}/checklists": []byte(`{"template_id":"` + s.checklistTemplate.String() + `"}`),
		// The graph's import suggests one host and proposes no finding.
		"POST /api/internal/engagements/{id}/imports/{importId}/apply": []byte(`{"hosts":[{"index":0,"in_scope":true}]}`),
		"POST /api/internal/engagements/{id}/reports":                  []byte(`{"template_version_id":"` + s.reportTemplate.String() + `"}`),
		// The graph's finding is a draft.
		"POST /api/internal/engagements/{id}/reports/{reportId}/finalize": []byte(
			`{"acknowledge":["` + reports.WarnFindingsNotFinal + `"],"reason":"The draft is informational."}`),
	}
}

// stackStatuses replace the success status of the fake-service test where
// the real services refuse the request for a reason that is not about
// visibility: the graph's engagement is a draft, so a questionnaire cannot
// be sent, and its questionnaire is submitted, so it cannot be deleted.
// The answer still proves that the own objects are visible (not 404).
var stackStatuses = map[string]int{
	"POST /api/internal/engagements/{id}/questionnaires":                     http.StatusConflict,
	"DELETE /api/internal/engagements/{id}/questionnaires/{questionnaireId}": http.StatusConflict,
	// A draft takes no vault entries and no changes to them.
	"POST /api/internal/engagements/{id}/vault":          http.StatusConflict,
	"PUT /api/internal/engagements/{id}/vault/{entryId}": http.StatusConflict,
	// A draft publishes nothing, and the graph's version is not published.
	"POST /api/internal/engagements/{id}/reports/{reportId}/publish":  http.StatusConflict,
	"POST /api/internal/engagements/{id}/reports/{reportId}/withdraw": http.StatusConflict,
	// No published version contains the graph's finding.
	"POST /api/internal/engagements/{id}/findings/{findingId}/remediation": http.StatusConflict,
	// The graph's round is in progress and the engagement a draft:
	// no new round, no change of the request, no start or decline, and no
	// completion without results.
	"POST /api/internal/engagements/{id}/retests":                     http.StatusConflict,
	"PUT /api/internal/engagements/{id}/retests/{retestId}":           http.StatusConflict,
	"POST /api/internal/engagements/{id}/retests/{retestId}/start":    http.StatusConflict,
	"POST /api/internal/engagements/{id}/retests/{retestId}/decline":  http.StatusConflict,
	"POST /api/internal/engagements/{id}/retests/{retestId}/complete": http.StatusConflict,
}

// target fills the path; pick returns the graph for the n-th parameter.
func (r stackRequest) target(pick func(n int, key string) id.ID) string {
	out := r.path
	for n := 0; strings.Contains(out, "{"); n++ {
		start, end := strings.Index(out, "{"), strings.Index(out, "}")
		key := paramKey(r.path, out[start+1:end])
		out = out[:start] + pick(n, key).String() + out[end+1:]
	}
	return out + r.fx.query
}

func (r stackRequest) body(g graph) []byte {
	b := r.raw
	for k, v := range g {
		b = bytes.ReplaceAll(b, []byte("{"+k+"}"), []byte(v.String()))
	}
	return b
}

// snapshot renders every row of every engagement-bound table that belongs
// to engagement eid, in a stable order.
// It takes its own context because it also runs in a cleanup, after the
// test's context is cancelled.
func (s *stack) snapshot(ctx context.Context, t *testing.T, eid id.ID) string {
	t.Helper()
	var tables []string
	for _, row := range s.rows(ctx, t, `SELECT table_name FROM information_schema.columns
		WHERE table_schema = DATABASE() AND column_name = 'engagement_id' ORDER BY table_name`) {
		tables = append(tables, row[len("TABLE_NAME="):])
	}
	if len(tables) < 10 {
		t.Fatalf("engagement-bound tables = %v", tables)
	}
	var out strings.Builder
	dump := func(name, query string) {
		lines := s.rows(ctx, t, query, eid)
		slices.Sort(lines)
		fmt.Fprintf(&out, "%s (%d)\n%s\n", name, len(lines), strings.Join(lines, "\n"))
	}
	dump("engagements", "SELECT * FROM engagements WHERE id = ?")
	for _, table := range tables {
		query := "SELECT * FROM `" + table + "` WHERE engagement_id = ?"
		if table == "report_downloads" {
			// The admin's sanity reads download the foreign report, which is
			// recorded; anyone else's download would show.
			query += " AND user_id <> UNHEX('" + hex.EncodeToString(s.adminID[:]) + "')"
		}
		dump(table, query)
	}
	return out.String()
}

// rows renders each result row as "column=value …"; a single column's
// value is plain text, several columns' values are hex.
func (s *stack) rows(ctx context.Context, t *testing.T, query string, args ...any) []string {
	t.Helper()
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		vals := make([]sql.RawBytes, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		var line strings.Builder
		for i, v := range vals {
			if len(cols) == 1 {
				fmt.Fprintf(&line, "%s=%s", strings.ToUpper(cols[i]), v)
				continue
			}
			fmt.Fprintf(&line, "%s=%x ", cols[i], []byte(v))
		}
		out = append(out, line.String())
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestScopedRoutesOnTheRealStack repeats TestScopedRoutesHideForeignObjects
// with the real services and a real database instead of fakes: the fake test proves that handlers map "not
// visible" to the same 404; this one proves that the services' queries
// make a foreign object invisible, including the many queries exempted
// from the scope predicate because a scoped lock runs before them.
//
// For every scoped route a pentester assigned only to their own
// engagements requests:
//   - a foreign engagement's objects, which must answer exactly like
//     missing ones (404, same body);
//   - for routes with more than one parameter, the own engagement with the
//     foreign engagement's child objects, which must answer exactly like
//     the own engagement with missing children (cross-engagement
//     references).
//
// Afterwards nothing of the foreign engagement has changed (every row of
// every engagement-bound table compared). Sanity checks keep the test
// honest: every request succeeds on a fresh own engagement, and the admin
// reads the foreign objects, so a 404 is never due to a bad fixture.
func TestScopedRoutesOnTheRealStack(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	foreign := s.newGraph(t, s.paul, s.admin)
	ownBase := s.newGraph(t, s.peteID, s.pete)
	before := s.snapshot(t.Context(), t, foreign["id"])
	// Runs after every parallel route subtest has finished.
	t.Cleanup(func() {
		if after := s.snapshot(context.Background(), t, foreign["id"]); after != before {
			t.Errorf("the foreign engagement changed:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
	bodies := s.stackBodies()

	var reqs []stackRequest
	for _, r := range s.srv.Routes() {
		if !scopedObjectKinds[routeObjects[r.Pattern]] {
			continue
		}
		method, path, _ := strings.Cut(r.Pattern, " ")
		fx, ok := scopedFixtures[r.Pattern]
		switch {
		case ok:
		case method == http.MethodGet:
			fx = scopedFixture{status: http.StatusOK}
		default:
			t.Fatalf("route %q: add a request fixture to scopedFixtures", r.Pattern)
		}
		raw := []byte(fx.body)
		if b, ok := bodies[r.Pattern]; ok {
			raw = b
		}
		if st, ok := stackStatuses[r.Pattern]; ok {
			fx.status = st
		}
		reqs = append(reqs, stackRequest{method: method, path: path, fx: fx, raw: raw})
	}
	if len(reqs) < 45 {
		t.Fatalf("only %d scoped routes", len(reqs))
	}

	for _, r := range reqs {
		t.Run(r.method+" "+r.path, func(t *testing.T) {
			t.Parallel()
			s.checkRoute(t, r, foreign, ownBase)
		})
	}
}

// checkRoute runs the requests of TestScopedRoutesOnTheRealStack for one
// route.
func (s *stack) checkRoute(t *testing.T, r stackRequest, foreign, ownBase graph) {
	t.Helper()
	pattern := r.method + " " + r.path
	send := func(token string, pick func(int, string) id.ID, body graph) (int, string) {
		code, out := s.do(t, token, r.method, r.target(pick), r.fx.contentType, r.body(body), r.fx.ifMatch)
		var m map[string]any
		_ = json.Unmarshal(out, &m)
		delete(m, "request_id")
		j, _ := json.Marshal(m)
		return code, string(j)
	}
	all := func(g graph) func(int, string) id.ID { return func(_ int, k string) id.ID { return g[k] } }

	// Foreign equals missing.
	missing := missingGraph(t, foreign)
	fCode, fBody := send(s.pete, all(foreign), foreign)
	mCode, mBody := send(s.pete, all(missing), missing)
	if fCode != http.StatusNotFound || mCode != http.StatusNotFound || fBody != mBody {
		t.Errorf("%s: foreign = %d %s, missing = %d %s", pattern, fCode, fBody, mCode, mBody)
	}

	// Own engagement, foreign children equals own engagement, missing
	// children.
	if strings.Count(r.path, "{") > 1 {
		mixed := func(children graph) func(int, string) id.ID {
			return func(n int, k string) id.ID {
				if n == 0 {
					return ownBase["id"]
				}
				return children[k]
			}
		}
		cCode, cBody := send(s.pete, mixed(foreign), foreign)
		cmCode, cmBody := send(s.pete, mixed(missing), missing)
		if cCode != http.StatusNotFound || cmCode != http.StatusNotFound || cBody != cmBody {
			t.Errorf("%s: own engagement with foreign children = %d %s, with missing children = %d %s",
				pattern, cCode, cBody, cmCode, cmBody)
		}
	}

	// Sanity: the admin reads the foreign objects; the pentester's
	// request succeeds on an own engagement (a fresh one for changes).
	if r.method == http.MethodGet {
		if code, body := send(s.admin, all(foreign), foreign); code != http.StatusOK {
			t.Errorf("%s: admin reading the foreign objects = %d %s", pattern, code, body)
		}
		if code, body := send(s.pete, all(ownBase), ownBase); code != http.StatusOK {
			t.Errorf("%s: own objects = %d %s", pattern, code, body)
		}
		return
	}
	own := s.newGraph(t, s.peteID, s.pete)
	if code, body := send(s.pete, all(own), own); code != r.fx.status {
		t.Errorf("%s: own objects = %d %s, want %d", pattern, code, body, r.fx.status)
	}
}

// stackVaultKeys returns a vault key ring for the stack.
func stackVaultKeys(t *testing.T) *vault.Keyring {
	t.Helper()
	k, err := vault.NewKeyring(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}
