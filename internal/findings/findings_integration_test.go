//go:build integration

package findings_test

import (
	"database/sql"
	"encoding/json"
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
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

type env struct {
	svc         *findings.Service
	engagements *engagements.Service
	scope       *scope.Service
	lifecycle   *lifecycle.Service
	db          *sql.DB
	ada, pete   audit.Actor
	paul        audit.Actor
	// all is the admin scope; peteSc and paulSc are pentesters' scopes.
	all, peteSc, paulSc policy.InternalScope
	// own is assigned to Pete (owner); Paul is not on it.
	own id.ID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	e := &env{
		svc:         findings.New(findings.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t)}),
		engagements: engagements.New(engagements.Options{DB: pool, Audit: rec}),
		scope:       scope.New(scope.Options{DB: pool, Audit: rec}),
		lifecycle:   lifecycle.New(lifecycle.Options{DB: pool, Audit: rec, Keys: audittest.Keyring(t)}),
		db:          pool,
	}
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.paul = audit.Actor{UserID: paulID, Source: audit.SourceHTTP, ClientIP: "198.51.100.9"}
	e.all = scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)
	cl, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: "ACME Ltd"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.engagements.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{
		ClientID: cl.ID, Name: "Web", Description: "Internal app", OwnerID: peteID,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.own = g.ID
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

func (e *env) addScope(t *testing.T, typ, value string, in bool) {
	t.Helper()
	if _, err := e.scope.Create(t.Context(), e.all, e.ada, e.own, scope.Input{Type: typ, Value: value, InScope: in}); err != nil {
		t.Fatal(err)
	}
}

func wantWarnings(t *testing.T, err error, want ...string) {
	t.Helper()
	var we *findings.WarningsError
	if !errors.As(err, &we) || strings.Join(we.Warnings, ",") != strings.Join(want, ",") {
		t.Fatalf("error = %v, want warnings %v", err, want)
	}
}

// payloads are stored as written and come back only as source text and as
// text of the document tree.
var payloads = []string{
	`<script>alert(1)</script>`,
	`<img src=x onerror=alert(1)>`,
	`[click](javascript:alert(1))`,
	`[x](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)`,
	`<a href="javascript:alert(1)">x</a>`,
	"```html\n<svg onload=alert(1)>\n```",
	`![x](javascript:alert(1))`,
	`<iframe srcdoc="<script>alert(1)</script>"></iframe>`,
}

// walk visits every node of a tree.
func walk(n markdown.Node, fn func(markdown.Node)) {
	fn(n)
	for _, c := range n.Children {
		walk(c, fn)
	}
}

// TestPayloadsComeBackInert: script payloads in every Markdown field are
// stored as source; their trees hold them as text (or code) only, and every
// link of a tree points to an http, https or mailto URL.
func TestPayloadsComeBackInert(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	body := strings.Join(payloads, "\n\n")
	f, err := e.svc.Create(t.Context(), e.peteSc, e.pete, e.own, findings.Input{
		Title: `<script>alert("title")</script>`, Severity: "high",
		Description: body, Impact: body, Recommendation: body, References: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.Get(t.Context(), e.peteSc, e.own, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Description != body || got.Title != `<script>alert("title")</script>` {
		t.Errorf("source not kept: %q", got.Description)
	}
	allowed := []string{
		markdown.TypeDocument, markdown.TypeParagraph, markdown.TypeHeading, markdown.TypeBlockquote, markdown.TypeList,
		markdown.TypeListItem, markdown.TypeCodeBlock, markdown.TypeThematicBreak, markdown.TypeTable, markdown.TypeTableRow,
		markdown.TypeTableCell, markdown.TypeText, markdown.TypeEmphasis, markdown.TypeStrong, markdown.TypeStrikethrough,
		markdown.TypeCode, markdown.TypeLink, markdown.TypeBreak, markdown.TypeTask,
	}
	for _, d := range []markdown.Node{got.Docs.Description, got.Docs.Impact, got.Docs.Recommendation, got.Docs.References} {
		walk(d, func(n markdown.Node) {
			if !slices.Contains(allowed, n.Type) {
				t.Errorf("node type %q", n.Type)
			}
			if n.Type == markdown.TypeLink {
				if _, ok := markdown.SafeHref(n.Href); !ok {
					t.Errorf("unsafe link %q", n.Href)
				}
			}
		})
	}
	// The raw HTML block arrives as code, and the payload text survives as
	// text: nothing is silently dropped either.
	raw, err := json.Marshal(got.Docs.Description)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"lang":"html"`, `alert(1)`, `onerror`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("tree lacks %s: %s", want, raw)
		}
	}
}

func TestOutOfScopeAssetsNeedAcknowledgement(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.addScope(t, "cidr", "10.0.0.0/24", true)
	e.addScope(t, "ip", "10.0.0.9", false)

	assets := []findings.AssetInput{
		{Type: "ip", Value: "10.0.0.5"},
		{Type: "ip", Value: "10.0.0.9"},
		{Type: "domain", Value: "example.org"},
	}
	in := findings.Input{Title: "Weak TLS", Severity: "medium", Assets: assets}
	wantWarnings(t, errOf(e.svc.Create(ctx, e.peteSc, e.pete, e.own, in)), "asset.not_in_scope@2", "asset.out_of_scope@1")
	// One code too few is no acknowledgement.
	in.Acknowledge = []string{"asset.out_of_scope@1"}
	wantWarnings(t, errOf(e.svc.Create(ctx, e.peteSc, e.pete, e.own, in)), "asset.not_in_scope@2", "asset.out_of_scope@1")
	in.Acknowledge = []string{"asset.out_of_scope@1", "asset.not_in_scope@2"}
	var fe *findings.FieldError
	if _, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, in); !errors.As(err, &fe) || fe.Field != "reason" {
		t.Fatalf("acknowledged without reason: %v", err)
	}
	if list, _ := e.svc.List(ctx, e.peteSc, e.own); len(list) != 0 {
		t.Fatalf("refused creations stored findings: %+v", list)
	}
	const reason = "Shared load balancer confirmed by the client"
	in.Reason = reason
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, in)
	if err != nil {
		t.Fatal(err)
	}
	var cov []string
	for _, a := range f.Assets {
		cov = append(cov, a.Coverage+"/"+map[bool]string{true: "ack", false: "-"}[a.Acknowledged])
	}
	if strings.Join(cov, ",") != "in_scope/-,out_of_scope/ack,not_in_scope/ack" || f.AssetCount != 3 {
		t.Errorf("assets = %v", cov)
	}

	// The timeline names the finding and the codes, with the reason.
	tl, err := e.lifecycle.Timeline(ctx, e.peteSc, e.own)
	if err != nil {
		t.Fatal(err)
	}
	if len(tl) != 1 || tl[0].Kind != lifecycle.KindFindingScope || tl[0].Finding == nil || tl[0].Finding.ID != f.ID ||
		tl[0].Finding.Title != "Weak TLS" || strings.Join(tl[0].Warnings, ",") != "asset.not_in_scope,asset.out_of_scope" ||
		tl[0].Reason != reason {
		t.Fatalf("timeline = %+v", tl)
	}
	// The audit event: codes, timeline event and MAC; never title, reason or values.
	ev, ok := audittest.Find(t, e.db, audit.ActionFindingCreate, audit.OutcomeSuccess)
	if !ok || ev.TargetID != e.own || ev.Details["finding_id"] != f.ID.String() || ev.Details["severity"] != "medium" ||
		ev.Details["assets"] != "3" || ev.Details["warnings"] != "asset.not_in_scope,asset.out_of_scope" ||
		ev.Details["timeline_event_id"] != tl[0].ID.String() {
		t.Fatalf("create event = %+v", ev)
	}
	if !audittest.Keyring(t).CheckDetailMAC(ev.Details["reason_key_id"], lifecycle.ReasonMACPurpose, []byte(reason), ev.Details["reason_mac"]) {
		t.Error("the reason's MAC does not check")
	}
	for _, x := range audittest.Events(t, e.db) {
		for _, v := range x.Details {
			if strings.Contains(v, "TLS") || strings.Contains(v, "balancer") || strings.Contains(v, "example.org") {
				t.Errorf("%s carries content: %q", x.Action, v)
			}
		}
	}

	// Unchanged assets in another order: nothing to acknowledge again.
	in = findings.Input{Title: "Weak TLS", Severity: "high", Assets: []findings.AssetInput{assets[2], assets[0], assets[1]}}
	f, err = e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, in)
	if err != nil {
		t.Fatal(err)
	}
	// A new out-of-scope asset: only it is warned about.
	in.Assets = append(in.Assets, findings.AssetInput{Type: "url", Value: "https://other.example.net/"})
	wantWarnings(t, errOf(e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, in)), "asset.not_in_scope@3")
	in.Acknowledge, in.Reason = []string{"asset.not_in_scope@3"}, "Redirect target"
	if f, err = e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, in); err != nil {
		t.Fatal(err)
	}
	ev, _ = audittest.Find(t, e.db, audit.ActionFindingUpdate, audit.OutcomeSuccess)
	if ev.Details["changed"] != "assets" || ev.Details["warnings"] != "asset.not_in_scope" {
		t.Errorf("update event = %+v", ev.Details)
	}
	// Bringing the asset into scope clears its warning when read.
	e.addScope(t, "domain", "other.example.net", true)
	if f, err = e.svc.Get(ctx, e.peteSc, e.own, f.ID); err != nil || f.Assets[3].Coverage != scope.CoverageIn {
		t.Errorf("after scoping: %+v %v", f.Assets, err)
	}

	// Deleting the finding keeps the timeline event, without the finding.
	if err := e.svc.Delete(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version); err != nil {
		t.Fatal(err)
	}
	tl, _ = e.lifecycle.Timeline(ctx, e.peteSc, e.own)
	if len(tl) != 2 || tl[0].Finding == nil || !tl[0].Finding.ID.IsZero() || tl[0].Finding.Title != "" {
		t.Errorf("timeline after delete = %+v", tl)
	}
}

func TestFindingFields(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	for _, c := range []struct {
		in           findings.Input
		field, cause string
	}{
		{findings.Input{Title: " ", Severity: "low"}, "title", findings.ReasonRequired},
		{findings.Input{Title: strings.Repeat("x", findings.MaxTitle+1), Severity: "low"}, "title", findings.ReasonTooLong},
		{findings.Input{Title: "T", Severity: "severe"}, "severity", findings.ReasonUnknownSeverity},
		{findings.Input{Title: "T", Severity: "low", Impact: strings.Repeat("x", findings.MaxMarkdown+1)}, "impact", findings.ReasonTooLong},
		{findings.Input{Title: "T", Severity: "low", Assets: []findings.AssetInput{{Type: "ip", Value: "10.0.0.1"}, {Type: "ip", Value: "999.1.1.1"}}}, "assets[1].value", scope.ReasonInvalid},
		{findings.Input{Title: "T", Severity: "low", Assets: []findings.AssetInput{{Type: "ip", Value: "10.0.0.1"}, {Type: "ip", Value: "10.0.0.1"}}}, "assets[1].value", findings.ReasonDuplicate},
		{findings.Input{Title: "T", Severity: "low", Assets: []findings.AssetInput{{Type: "host", Value: "a"}}}, "assets[0].type", scope.ReasonUnknownType},
	} {
		var fe *findings.FieldError
		if _, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, c.in); !errors.As(err, &fe) || fe.Field != c.field || fe.Reason != c.cause {
			t.Errorf("%s: %v, want %s/%s", c.field, err, c.field, c.cause)
		}
	}

	// Highest severity first; a stale version is refused.
	low, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "Banner", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "RCE", Severity: "critical"}); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.List(ctx, e.peteSc, e.own)
	if err != nil || len(list) != 2 || list[0].Title != "RCE" || list[1].Title != "Banner" {
		t.Fatalf("list = %+v %v", list, err)
	}
	if _, err := e.svc.Update(ctx, e.peteSc, e.pete, e.own, low.ID, low.Version+1, findings.Input{Title: "B", Severity: "low"}); !errors.Is(err, findings.ErrVersionMismatch) {
		t.Errorf("stale update: %v", err)
	}
	if err := e.svc.Delete(ctx, e.peteSc, e.pete, e.own, low.ID, low.Version+1); !errors.Is(err, findings.ErrVersionMismatch) {
		t.Errorf("stale delete: %v", err)
	}
}

const (
	v31Critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"                    // 9.8
	v31Medium   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"                    // 6.1
	v40Tie      = "CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:H/SA:H" // 4.9 (FIRST)
	v31None     = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"                    // 0.0
)

// TestSeverityFromCVSS: the severity follows the score unless it
// is overridden with a reason; the reason must not outlive the override.
func TestSeverityFromCVSS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	for _, c := range []struct {
		in           findings.Input
		field, cause string
	}{
		{findings.Input{Title: "T"}, "severity", findings.ReasonRequired},
		{findings.Input{Title: "T", CVSS: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, "cvss", "unsupported_version"},
		{findings.Input{Title: "T", CVSS: "CVSS:3.1/AV:N"}, "cvss", "invalid"},
		{findings.Input{Title: "T", CVSS: v31Critical, Severity: "bad"}, "severity", findings.ReasonUnknownSeverity},
		{findings.Input{Title: "T", CVSS: v31Critical, Severity: "low"}, "severity_reason", findings.ReasonRequired},
		{findings.Input{Title: "T", CVSS: v31Critical, SeverityReason: "x"}, "severity_reason", findings.ReasonNotApplicable},
		{findings.Input{Title: "T", Severity: "low", SeverityReason: "x"}, "severity_reason", findings.ReasonNotApplicable},
		{findings.Input{Title: "T", CVSS: v31Critical, Severity: "low", SeverityReason: strings.Repeat("x", findings.MaxSeverityReason+1)}, "severity_reason", findings.ReasonTooLong},
	} {
		var fe *findings.FieldError
		if _, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, c.in); !errors.As(err, &fe) || fe.Field != c.field || fe.Reason != c.cause {
			t.Errorf("%+v: %v, want %s/%s", c.in, err, c.field, c.cause)
		}
	}

	// Derived: no severity, or the one the score rates.
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "RCE", CVSS: " CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N "})
	if err != nil {
		t.Fatal(err)
	}
	if f.Severity != findings.SeverityCritical || f.Source != findings.SourceCVSS || f.CVSS == nil ||
		f.CVSS.Vector != v31Critical || f.CVSS.String() != "9.8" || f.SeverityReason != "" {
		t.Fatalf("derived = %+v %+v", f.Summary, f.CVSS)
	}
	tie, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "Tie", CVSS: v40Tie, Severity: "medium"})
	if err != nil || tie.Source != findings.SourceCVSS || tie.CVSS.String() != "4.9" || tie.CVSS.Kind != "CVSS-B" {
		t.Fatalf("4.0 = %+v %v", tie.CVSS, err)
	}
	none, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "Info", CVSS: v31None})
	if err != nil || none.Severity != findings.SeverityInfo || none.Source != findings.SourceCVSS {
		t.Fatalf("0.0 = %+v %v", none.Summary, err)
	}

	// Override: a different severity with a reason.
	f, err = e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, findings.Input{
		Title: "RCE", CVSS: v31Critical, Severity: "high", SeverityReason: "Reachable from the VPN only.",
	})
	if err != nil || f.Severity != findings.SeverityHigh || f.Source != findings.SourceManual || f.SeverityReason != "Reachable from the VPN only." {
		t.Fatalf("override = %+v %q %v", f.Summary, f.SeverityReason, err)
	}
	ev, _ := audittest.Find(t, e.db, audit.ActionFindingUpdate, audit.OutcomeSuccess)
	if ev.Details["severity"] != "high" || ev.Details["severity_source"] != "manual" ||
		ev.Details["changed"] != "severity,severity_source,severity_reason" {
		t.Errorf("override event = %+v", ev.Details)
	}
	// A new vector whose rating matches the override ends it; the reason
	// must then go.
	if _, err := e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, findings.Input{
		Title: "RCE", CVSS: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", Severity: "high", SeverityReason: "Reachable from the VPN only.",
	}); !isField(err, "severity_reason", findings.ReasonNotApplicable) {
		t.Errorf("stale reason: %v", err)
	}
	f, err = e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, findings.Input{
		Title: "RCE", CVSS: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", Severity: "high",
	})
	if err != nil || f.Source != findings.SourceCVSS || f.CVSS.String() != "8.1" || f.SeverityReason != "" {
		t.Fatalf("back to derived = %+v %+v %v", f.Summary, f.CVSS, err)
	}
	// Removing the vector makes the severity manual without an override.
	f, err = e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, findings.Input{Title: "RCE", Severity: "high"})
	if err != nil || f.Source != findings.SourceManual || f.CVSS != nil {
		t.Fatalf("without vector = %+v %v", f.Summary, err)
	}
	ev, _ = audittest.Find(t, e.db, audit.ActionFindingUpdate, audit.OutcomeSuccess)
	if ev.Details["changed"] != "cvss,severity_source" {
		t.Errorf("vector removal event = %+v", ev.Details)
	}

	// The list: severity first, then score, unscored last within a severity.
	if _, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "XSS", CVSS: v31Medium}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "Manual medium", Severity: "medium"}); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.List(ctx, e.peteSc, e.own)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, it := range list {
		order = append(order, it.Title)
	}
	if strings.Join(order, ",") != "RCE,XSS,Tie,Manual medium,Info" {
		t.Errorf("order = %v", order)
	}
	// No vector or reason text in the audit log.
	for _, x := range audittest.Events(t, e.db) {
		for _, v := range x.Details {
			if strings.Contains(v, "CVSS:") || strings.Contains(v, "VPN") {
				t.Errorf("%s carries content: %q", x.Action, v)
			}
		}
	}
}

// TestStoredScoreIsKept: a finding shows the score computed when it was
// saved, even if scoring would now give another.
func TestStoredScoreIsKept(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "RCE", CVSS: v31Critical})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(ctx, "UPDATE findings SET cvss_tenths = 97 WHERE id = ?", f.ID); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.Get(ctx, e.peteSc, e.own, f.ID)
	if err != nil || got.CVSS.String() != "9.7" || got.CVSS.BaseTenths != 98 {
		t.Fatalf("stored score = %+v %v", got.CVSS, err)
	}
	// The database refuses inconsistent rows.
	for _, q := range []string{
		"UPDATE findings SET cvss_tenths = NULL WHERE id = ?",
		"UPDATE findings SET cvss_tenths = 101 WHERE id = ?",
		"UPDATE findings SET severity_source = 'manual' WHERE id = ?",
		"UPDATE findings SET severity_reason = 'x' WHERE id = ?",
		"UPDATE findings SET cvss_vector = '', cvss_tenths = NULL WHERE id = ?",
	} {
		if _, err := e.db.ExecContext(ctx, q, f.ID); err == nil {
			t.Errorf("%s was accepted", q)
		}
	}
}

// TestFindingCWE: an optional entry of the pinned CWE List. An absent number
// keeps the stored one, so that a client that does not know the field cannot
// clear it.
func TestFindingCWE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	in := func(n *int) findings.Input { return findings.Input{Title: "XSS", Severity: "high", CWE: n} }

	for _, n := range []int{-79, 99998, 99999} {
		if _, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, in(&n)); !isField(err, "cwe", findings.ReasonUnknownCWE) {
			t.Errorf("create with CWE %d = %v", n, err)
		}
	}
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, in(nil))
	if err != nil || f.CWE != nil {
		t.Fatalf("without a CWE = %+v, %v", f.CWE, err)
	}
	update := func(n *int) error {
		t.Helper()
		got, err := e.svc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, in(n))
		if err == nil {
			f = got
		}
		return err
	}
	if err := update(new(79)); err != nil || f.CWE == nil || f.CWE.ID != 79 || f.CWE.Name == "" || len(f.CWE.Warnings) != 0 {
		t.Fatalf("set = %+v, %v", f.CWE, err)
	}
	ev, _ := audittest.Find(t, e.db, audit.ActionFindingUpdate, audit.OutcomeSuccess)
	if ev.Details["changed"] != "cwe" {
		t.Errorf("event = %+v", ev.Details)
	}
	if err := update(nil); err != nil || f.CWE == nil || f.CWE.ID != 79 {
		t.Errorf("absent = %+v, %v", f.CWE, err)
	}
	if err := update(new(99999)); !isField(err, "cwe", findings.ReasonUnknownCWE) {
		t.Errorf("unknown = %v", err)
	}
	// A poor choice is taken, with a warning.
	if err := update(new(20)); err != nil || !slices.Equal(f.CWE.Warnings, []string{cwe.WarnDiscouraged}) {
		t.Errorf("discouraged = %+v, %v", f.CWE, err)
	}
	list, err := e.svc.List(ctx, e.peteSc, e.own)
	if err != nil || len(list) != 1 || list[0].CWE == nil || list[0].CWE.ID != 20 {
		t.Errorf("list = %+v, %v", list, err)
	}
	if err := update(new(0)); err != nil || f.CWE != nil {
		t.Errorf("clear = %+v, %v", f.CWE, err)
	}

	// A number that a later list no longer has stays readable and does not
	// block other changes, whether the client repeats it or not.
	if _, err := e.db.ExecContext(ctx, "UPDATE findings SET cwe = 99999 WHERE id = ?", f.ID); err != nil {
		t.Fatal(err)
	}
	for _, n := range []*int{nil, new(99999)} {
		if err := update(n); err != nil || f.CWE == nil || f.CWE.ID != 99999 || !slices.Equal(f.CWE.Warnings, []string{cwe.WarnUnknown}) {
			t.Errorf("stored unknown number = %+v, %v", f.CWE, err)
		}
	}
	if _, err := e.db.ExecContext(ctx, "UPDATE findings SET cwe = 0 WHERE id = ?", f.ID); err == nil {
		t.Error("the database takes CWE 0")
	}

	// It is content: locked with the rest once the finding is final.
	f, err = e.svc.ChangeStatus(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, findings.StatusInput{Action: string(findings.ActionFinalize)})
	if err != nil {
		t.Fatal(err)
	}
	if err := update(new(79)); err == nil {
		t.Error("the CWE of a final finding was changed")
	}
}

func isField(err error, field, reason string) bool {
	var fe *findings.FieldError
	return errors.As(err, &fe) && fe.Field == field && fe.Reason == reason
}

// TestMarkdownSourceAndTrees: Markdown keeps the indentation of its first
// line, and trees stored in an older format are made again on read without
// a write.
func TestMarkdownSourceAndTrees(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{
		Title: "Root shell", Severity: "high",
		Description: "\r\n  \n    $ id\n    uid=0(root)\n\n\t",
		Impact:      "0. zero\n1. one",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.Description != "    $ id\n    uid=0(root)" {
		t.Errorf("description stored as %q", f.Description)
	}
	if d := f.Docs.Description.Children; len(d) != 1 || d[0].Type != markdown.TypeCodeBlock || d[0].Text != "$ id\nuid=0(root)\n" {
		t.Errorf("description tree = %+v, want one code block", d)
	}
	startOf := func(f findings.Finding) *int {
		if l := f.Docs.Impact.Children; len(l) == 1 && l[0].Type == markdown.TypeList {
			return l[0].Start
		}
		return nil
	}
	if s := startOf(f); s == nil || *s != 0 {
		t.Errorf("list from zero: start = %v", s)
	}

	// A tree of another format is made again from the source.
	if _, err := e.db.ExecContext(ctx, `UPDATE findings SET docs = '{}', docs_version = 0 WHERE id = ?`, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(ctx, e.paulSc, e.own, f.ID); !errors.Is(err, findings.ErrNotFound) {
		t.Fatalf("foreign read: %v", err)
	}
	got, err := e.svc.Get(ctx, e.peteSc, e.own, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s := startOf(got); s == nil || *s != 0 {
		t.Errorf("re-parsed list: start = %v", s)
	}
	var version int
	if err := e.db.QueryRowContext(ctx, `SELECT docs_version FROM findings WHERE id = ?`, f.ID).Scan(&version); err != nil || version != 0 {
		t.Errorf("docs_version after read = %d, %v; want 0 (no write on read)", version, err)
	}
}

// TestFindingsOfForeignEngagementsDoNotExist: a pentester who is not on the
// team gets ErrNotFound for every operation and changes nothing.
func TestFindingsOfForeignEngagementsDoNotExist(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	f, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "XSS", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	in := findings.Input{Title: "Changed", Severity: "low"}
	for name, err := range map[string]error{
		"list":   errOf(e.svc.List(ctx, e.paulSc, e.own)),
		"get":    errOf(e.svc.Get(ctx, e.paulSc, e.own, f.ID)),
		"create": errOf(e.svc.Create(ctx, e.paulSc, e.paul, e.own, in)),
		"update": errOf(e.svc.Update(ctx, e.paulSc, e.paul, e.own, f.ID, f.Version, in)),
		"delete": e.svc.Delete(ctx, e.paulSc, e.paul, e.own, f.ID, f.Version),
	} {
		if !errors.Is(err, findings.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A finding is addressed through its own engagement only.
	other, err := e.engagements.Create(ctx, e.all, e.ada, engagements.NewEngagement{
		ClientID: e.get(t).Client.ID, Name: "Other", OwnerID: e.ada.UserID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(ctx, e.all, other.ID, f.ID); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("finding through another engagement: %v", err)
	}
	if got, err := e.svc.Get(ctx, e.all, e.own, f.ID); err != nil || got.Title != "XSS" || got.Version != 1 {
		t.Errorf("finding changed: %+v %v", got, err)
	}
}

// TestDeletingTheEngagementCountsFindings: a draft goes with its findings.
func TestDeletingTheEngagementCountsFindings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.addScope(t, "ip", "10.0.0.1", true)
	if _, err := e.svc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{
		Title: "XSS", Severity: "high", Assets: []findings.AssetInput{{Type: "ip", Value: "10.0.0.2"}},
		Acknowledge: []string{"asset.not_in_scope@0"}, Reason: "Sister host",
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.engagements.Delete(ctx, e.all, e.ada, e.own, e.get(t).Version); err != nil {
		t.Fatal(err)
	}
	ev, ok := audittest.Find(t, e.db, audit.ActionEngagementDelete, audit.OutcomeSuccess)
	if !ok || ev.Details["findings_deleted"] != "1" {
		t.Errorf("delete event = %+v", ev)
	}
}

func (e *env) get(t *testing.T) engagements.Engagement {
	t.Helper()
	g, err := e.engagements.Get(t.Context(), e.all, e.own)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func errOf[T any](_ T, err error) error { return err }
