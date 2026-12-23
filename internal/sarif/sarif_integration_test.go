//go:build integration

package sarif

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { dbtest.Main(m, &mysqlServer) }

// secret marks text that must never reach the file.
const secret = "SECRET-NOT-IN-EXPORT"

type env struct {
	db       *sql.DB
	rec      audit.Auditor
	files    *attachments.Service
	findings *findings.Service
	svc      *Service
	pete     audit.Actor
	peteSc   policy.InternalScope
	paulSc   policy.InternalScope
	all      policy.InternalScope
	eid      id.ID
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newEnv(t *testing.T) *env {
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
	e := &env{db: pool, rec: rec}
	e.files = attachments.New(attachments.Options{DB: pool, Audit: rec, Keys: ring, Backend: vol, MaxBytes: 1 << 20})
	e.findings = findings.New(findings.Options{DB: pool, Audit: rec, Blobs: e.files})
	e.svc = New(ServiceOptions{DB: pool, Audit: rec, Version: "test"})
	user := func(email string, role identity.Role) (id.ID, policy.InternalScope) {
		u, err := id.New()
		must(t, err)
		_, err = pool.ExecContext(ctx, `INSERT INTO users (id, email, display_name, role, password_hash) VALUES (?, ?, ?, ?, 'x')`,
			u, email, secret+" "+string(role), string(role))
		must(t, err)
		sc, ok := policy.InternalScopeFor(identity.Principal{UserID: u, Role: role, State: identity.StateFull})
		if !ok {
			t.Fatal("no scope")
		}
		return u, sc
	}
	adaID, all := user("ada@example.test", identity.RoleAdmin)
	peteID, peteSc := user("pete@example.test", identity.RolePentester)
	_, e.paulSc = user("paul@example.test", identity.RolePentester)
	e.all, e.peteSc = all, peteSc
	ada := audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	c, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(ctx, all, ada, clients.ClientInput{Name: secret + " client"})
	must(t, err)
	g, err := engagements.New(engagements.Options{DB: pool, Audit: rec}).Create(ctx, all, ada, engagements.NewEngagement{
		ClientID: c.ID, Name: secret + " engagement", Description: secret, OwnerID: peteID,
	})
	must(t, err)
	e.eid = g.ID
	return e
}

func (e *env) finding(t *testing.T, in findings.Input) id.ID {
	t.Helper()
	f, err := e.findings.Create(t.Context(), e.peteSc, e.pete, e.eid, in)
	must(t, err)
	return f.ID
}

func (e *env) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	_, err := e.db.ExecContext(t.Context(), query, args...)
	must(t, err)
}

func (e *env) export(t *testing.T, o Options) (File, run) {
	t.Helper()
	f, err := e.svc.Export(t.Context(), e.peteSc, e.pete, e.eid, o)
	must(t, err)
	if err := validateFile(t, officialSchema(t), f.Content); err != nil {
		t.Errorf("not valid SARIF: %v", err)
	}
	if f.SHA256 != sha256.Sum256(f.Content) {
		t.Error("the SHA-256 is not the file's")
	}
	var l sarifLog
	must(t, json.Unmarshal(f.Content, &l))
	return f, l.Runs[0]
}

func TestExport(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	// Without findings there is still a valid file.
	if _, r := e.export(t, Options{}); len(r.Results) != 0 {
		t.Errorf("results = %d", len(r.Results))
	}

	in := findings.Input{Title: "Stored script", Severity: "low", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", SeverityReason: secret}
	in.Description = "Seen here."
	in.Impact = "Sessions leak."
	first := e.finding(t, in)
	up, err := e.files.UploadEvidence(ctx, e.peteSc, e.pete, e.eid, first, secret+".txt", 5, bytes.NewReader([]byte("proof")))
	must(t, err)
	e.exec(t, `UPDATE evidence SET caption = ? WHERE id = ?`, secret+" caption", up.ID)
	// Written behind the application's back, with documents of an older
	// version: the export renders the text again.
	e.exec(t, `UPDATE findings SET description = ?, docs_version = 0, cwe = 79, status = 'final', finalized_at = NOW(6), remediation_status = 'resolved' WHERE id = ?`,
		"Seen here:\n\n!["+secret+".txt](evidence:"+strconv.Itoa(up.Number)+" \""+secret+"\")", first)
	// The origin and note of a Vulnatrix template, with its typical CVSS.
	e.exec(t, `UPDATE findings SET vulnatrix_id = 'VX-SECRET-01', vulnatrix_version = '1.0.0', vulnatrix_note = JSON_OBJECT('cwe_rationale', ?) WHERE id = ?`,
		secret, first)
	second := e.finding(t, findings.Input{Title: "Not final yet", Severity: "low"})

	f, r := e.export(t, Options{})
	if len(r.Results) != 1 || r.Results[0].RuleID != first.String() || r.Results[0].Properties.RemediationStatus != "resolved" {
		t.Fatalf("results = %+v", r.Results)
	}
	if want := "Seen here:\n\n(evidence 1, not included in this file)\n\nImpact:\n\nSessions leak."; r.Tool.Driver.Rules[0].FullDescription.Text != want {
		t.Errorf("text = %q", r.Tool.Driver.Rules[0].FullDescription.Text)
	}
	// Rated 9.8 but set to low by hand: the score must not outrank that.
	if p := r.Results[0].Properties; r.Tool.Driver.Rules[0].Properties != nil || p.Severity != "low" || p.CVSS == nil || p.CVSS.Score != "9.8" {
		t.Errorf("overridden severity: rule %+v, result %+v", r.Tool.Driver.Rules[0].Properties, p)
	}
	if again, _ := e.export(t, Options{}); !bytes.Equal(again.Content, f.Content) {
		t.Error("the same state gave another file")
	}
	all, r := e.export(t, Options{IncludeDrafts: true})
	if len(r.Results) != 2 || r.Results[1].RuleID != second.String() || r.Results[1].Properties.FindingStatus != "draft" {
		t.Fatalf("results with drafts = %+v", r.Results)
	}
	if bytes.Contains(all.Content, []byte(secret)) || bytes.Contains(all.Content, []byte("VX-SECRET")) {
		t.Error("the file holds data that must not leave")
	}

	// Every export is on record, with the digest of the file.
	rows, err := e.db.QueryContext(ctx, `SELECT details FROM audit_events WHERE action = 'finding.export' ORDER BY seq`)
	must(t, err)
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var b []byte
		must(t, rows.Scan(&b))
		var d map[string]string
		must(t, json.Unmarshal(b, &d))
		got = append(got, d["format"]+" "+d["findings"]+" "+d["include_drafts"])
		if len(got) == 4 && d["sha256"] != hex.EncodeToString(all.SHA256[:]) {
			t.Errorf("sha256 = %s", d["sha256"])
		}
	}
	must(t, rows.Err())
	if want := []string{"sarif 0 false", "sarif 1 false", "sarif 1 false", "sarif 2 true"}; !slices.Equal(got, want) {
		t.Errorf("audit = %q", got)
	}
}

func TestExportRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	in := findings.Input{Title: "T", Severity: "low"}
	in.Description = "Some text."
	fid := e.finding(t, in)

	missing, err := id.New()
	must(t, err)
	// Another tester's engagement does not exist; an admin sees it.
	if _, err := e.svc.Export(ctx, e.paulSc, e.pete, e.eid, Options{IncludeDrafts: true}); !errors.Is(err, ErrNotFound) {
		t.Errorf("foreign engagement: %v", err)
	}
	if _, err := e.svc.Export(ctx, e.all, e.pete, missing, Options{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing engagement: %v", err)
	}
	if _, err := e.svc.Export(ctx, e.all, e.pete, e.eid, Options{}); err != nil {
		t.Errorf("admin: %v", err)
	}

	small := New(ServiceOptions{DB: e.db, Audit: e.rec, Version: "test"})
	small.maxContent = 5
	if _, err := small.Export(ctx, e.peteSc, e.pete, e.eid, Options{IncludeDrafts: true}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	// Findings that are not exported do not count.
	if _, err := small.Export(ctx, e.peteSc, e.pete, e.eid, Options{}); err != nil {
		t.Errorf("without drafts: %v", err)
	}

	// Without the record there is no file.
	broken := New(ServiceOptions{DB: e.db, Audit: failingAudit{e.rec}, Version: "test"})
	if f, err := broken.Export(ctx, e.peteSc, e.pete, e.eid, Options{}); err == nil || f.Content != nil {
		t.Errorf("unrecorded export: %d bytes, %v", len(f.Content), err)
	}

	// A purged engagement is gone.
	e.exec(t, `DELETE FROM findings WHERE id = ?`, fid)
	e.exec(t, `UPDATE engagements SET state = 'purged', purged_at = NOW(6), client_name = 'x', purge_report = '{}' WHERE id = ?`, e.eid)
	if _, err := e.svc.Export(ctx, e.all, e.pete, e.eid, Options{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("purged engagement: %v", err)
	}
}

type failingAudit struct{ audit.Auditor }

func (failingAudit) Atomic(context.Context, func(*sql.Tx, func(audit.Event)) error) error {
	return errors.New("no audit log")
}
