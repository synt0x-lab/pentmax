package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

const xssTitle = `<script>alert("t")</script>`

var xssBody = "<img src=x onerror=alert(1)>\n\n[x](javascript:alert(1))\n\n<script>alert(2)</script>"

// fakeFindings answers with the error chosen by the test and records the
// input; the finding it returns carries script payloads.
type fakeFindings struct {
	err      error
	input    findings.Input
	version  uint32
	template id.ID
	status   findings.StatusInput
	comment  string
	deleted  id.ID
}

func (f *fakeFindings) finding() findings.Finding {
	doc := markdown.Parse(xssBody)
	score, err := cvss.Parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
	if err != nil {
		panic(err)
	}
	return findings.Finding{
		Summary: findings.Summary{
			ID: scopedItem, Title: xssTitle, Severity: findings.SeverityHigh, Source: findings.SourceManual, CVSS: &score,
			CWE:        &cwe.Entry{ID: 20, Name: "Improper Input Validation", Warnings: []string{cwe.WarnDiscouraged}},
			AssetCount: 1, Version: 4,
		},
		SeverityReason: "Compensating control.",
		Description:    xssBody,
		Docs:           findings.Docs{Description: doc, Impact: doc, Recommendation: doc, References: doc},
		Assets: []findings.Asset{{
			Type: scope.TypeURL, Value: "https://example.test/<script>", Coverage: scope.CoverageOut, Acknowledged: true,
		}},
		CreatedBy: findings.Ref{ID: testUserID, Name: "<b>pete</b>"}, UpdatedBy: findings.Ref{ID: testUserID, Name: "pete"},
	}
}

func (f *fakeFindings) List(context.Context, policy.InternalScope, id.ID) ([]findings.Summary, error) {
	return []findings.Summary{f.finding().Summary}, f.err
}

func (f *fakeFindings) Get(context.Context, policy.InternalScope, id.ID, id.ID) (findings.Finding, error) {
	return f.finding(), f.err
}

func (f *fakeFindings) Create(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, in findings.Input) (findings.Finding, error) {
	f.input = in
	return f.finding(), f.err
}

func (f *fakeFindings) Update(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32, in findings.Input) (findings.Finding, error) {
	f.input, f.version = in, v
	return f.finding(), f.err
}

func (f *fakeFindings) Delete(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32) error {
	f.version = v
	return f.err
}

func (f *fakeFindings) CreateFromTemplate(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, tid id.ID) (findings.Finding, error) {
	f.template = tid
	return f.finding(), f.err
}

func (f *fakeFindings) ChangeStatus(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32,
	in findings.StatusInput,
) (findings.Finding, error) {
	f.status, f.version = in, v
	out := f.finding()
	out.Status, out.Approved = findings.StatusFinal, true
	out.Finalized = &findings.Stamp{By: findings.Ref{ID: testUserID, Name: "<i>rita</i>"}}
	out.Editors = []findings.Ref{{ID: testUserID, Name: "pete"}}
	return out, f.err
}

func (f *fakeFindings) ListComments(context.Context, policy.InternalScope, id.ID, id.ID) ([]findings.Comment, error) {
	return []findings.Comment{{ID: scopedItem, Body: xssBody, Doc: markdown.Parse(xssBody), Author: findings.Ref{ID: testUserID, Name: "<b>pete</b>"}}}, f.err
}

func (f *fakeFindings) AddComment(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, body string) (findings.Comment, error) {
	f.comment = body
	return findings.Comment{ID: scopedItem, Body: body, Doc: markdown.Parse(body)}, f.err
}

func (f *fakeFindings) DeleteComment(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _, cid id.ID) error {
	f.deleted = cid
	return f.err
}

func newFindingsEnv(t *testing.T) (*authEnv, *fakeFindings) {
	t.Helper()
	fake := newFakeAuth()
	fake.sessions[tokenPentester] = identity.Principal{
		UserID: testUserID, Email: "pete@example.test", Role: identity.RolePentester, State: identity.StateFull,
	}
	ff := &fakeFindings{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Findings: ff, SPA: testSPA(),
	})
	return &authEnv{h: s.Handler(), fake: fake, srv: s}, ff
}

var findingsBase = "/api/internal/engagements/" + scopedOwn.String() + "/findings"

// TestFindingResponsesAreInert: payloads in titles, content, assets and
// names leave the API only JSON-escaped, as application/json that browsers
// must not sniff; the tree has links to safe URLs only.
func TestFindingResponsesAreInert(t *testing.T) {
	t.Parallel()
	e, _ := newFindingsEnv(t)
	for _, target := range []string{findingsBase, findingsBase + "/" + scopedItem.String()} {
		rec := e.do(t, http.MethodGet, target, "", withCookie(tokenPentester))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", target, rec.Code, rec.Body)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Error("missing nosniff")
		}
		if strings.ContainsAny(rec.Body.String(), "<>") {
			t.Errorf("unescaped markup in %s", rec.Body)
		}
	}
	rec := e.do(t, http.MethodGet, findingsBase+"/"+scopedItem.String(), "", withCookie(tokenPentester))
	if rec.Header().Get("ETag") != `"4"` {
		t.Errorf("ETag = %q", rec.Header().Get("ETag"))
	}
	var got struct {
		Title string `json:"title"`
		Docs  struct {
			Description markdown.Node `json:"description"`
		} `json:"docs"`
		Assets []map[string]any `json:"assets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Title != xssTitle || got.Assets[0]["coverage"] != "out_of_scope" || got.Assets[0]["acknowledged"] != true {
		t.Errorf("finding = %+v", got)
	}
	var walk func(markdown.Node)
	walk = func(n markdown.Node) {
		if n.Href != "" {
			if _, ok := markdown.SafeHref(n.Href); !ok {
				t.Errorf("unsafe href %q", n.Href)
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(got.Docs.Description)
}

func TestFindingRequests(t *testing.T) {
	t.Parallel()
	e, ff := newFindingsEnv(t)
	body := `{"title":"T","severity":"low","description":"d","assets":[{"type":"ip","value":"10.0.0.1","ports":"443"}],` +
		`"acknowledge":["asset.out_of_scope@0"],"reason":"r"}`
	if rec := e.do(t, http.MethodPost, findingsBase, body, withCookie(tokenPentester)); rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if ff.input.Title != "T" || ff.input.Severity != "low" || len(ff.input.Assets) != 1 || ff.input.Assets[0].Ports != "443" ||
		strings.Join(ff.input.Acknowledge, ",") != "asset.out_of_scope@0" || ff.input.Reason != "r" {
		t.Errorf("input = %+v", ff.input)
	}
	item := findingsBase + "/" + scopedItem.String()
	if rec := e.do(t, http.MethodPut, item, body, withCookie(tokenPentester)); rec.Code != http.StatusPreconditionRequired {
		t.Errorf("PUT without If-Match = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodPut, item, body, withCookie(tokenPentester), withHeader("If-Match", `"3"`)); rec.Code != http.StatusOK || ff.version != 3 {
		t.Errorf("PUT = %d, version %d", rec.Code, ff.version)
	}
	if rec := e.do(t, http.MethodDelete, item, "", withCookie(tokenPentester), withHeader("If-Match", `"4"`)); rec.Code != http.StatusNoContent || ff.version != 4 {
		t.Errorf("DELETE = %d, version %d", rec.Code, ff.version)
	}
	// Unknown members and too many acknowledgements are refused before the service.
	if rec := e.do(t, http.MethodPost, findingsBase, `{"title":"T","severity":"low","cvss_score":9.8}`, withCookie(tokenPentester)); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown member = %d", rec.Code)
	}
	many := `{"title":"T","severity":"low","acknowledge":[` + strings.TrimSuffix(strings.Repeat(`"a",`, maxAcknowledge+1), ",") + `]}`
	if rec := e.do(t, http.MethodPost, findingsBase, many, withCookie(tokenPentester)); rec.Code != http.StatusBadRequest {
		t.Errorf("too many acknowledgements = %d", rec.Code)
	}
	// CVSS: severity may be absent; vector and override reason pass through.
	withCVSS := `{"title":"T","cvss":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","severity_reason":"why","cwe":89}`
	if rec := e.do(t, http.MethodPost, findingsBase, withCVSS, withCookie(tokenPentester)); rec.Code != http.StatusCreated {
		t.Fatalf("create with CVSS = %d %s", rec.Code, rec.Body)
	}
	if ff.input.Severity != "" || !strings.HasPrefix(ff.input.CVSS, "CVSS:3.1/") || ff.input.SeverityReason != "why" ||
		ff.input.CWE == nil || *ff.input.CWE != 89 {
		t.Errorf("input = %+v", ff.input)
	}
}

// TestFindingCVSSResponse: the score, its source and the configured default
// version reach the client.
func TestFindingCVSSResponse(t *testing.T) {
	t.Parallel()
	e, _ := newFindingsEnv(t)
	var list struct {
		Items []struct {
			SeveritySource string `json:"severity_source"`
			CVSS           struct {
				Version string  `json:"version"`
				Score   float64 `json:"score"`
				Kind    string  `json:"kind"`
				Rating  string  `json:"rating"`
			} `json:"cvss"`
		} `json:"items"`
		Default string `json:"cvss_default_version"`
	}
	rec := e.do(t, http.MethodGet, findingsBase, "", withCookie(tokenPentester))
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	it := list.Items[0]
	if list.Default != "3.1" || it.SeveritySource != "manual" || it.CVSS.Version != "4.0" || it.CVSS.Score != 9.3 ||
		it.CVSS.Kind != "CVSS-B" || it.CVSS.Rating != "critical" {
		t.Errorf("list = %s", rec.Body)
	}
	rec = e.do(t, http.MethodGet, findingsBase+"/"+scopedItem.String(), "", withCookie(tokenPentester))
	if !strings.Contains(rec.Body.String(), `"severity_reason":"Compensating control."`) {
		t.Errorf("finding = %s", rec.Body)
	}
	const weakness = `"cwe":{"id":20,"name":"Improper Input Validation","warnings":["discouraged"]}`
	if !strings.Contains(rec.Body.String(), weakness) {
		t.Errorf("finding lacks the CWE: %s", rec.Body)
	}
}

func TestCVSSScore(t *testing.T) {
	t.Parallel()
	e, _ := newFindingsEnv(t)
	const path = "/api/internal/cvss/score"
	rec := e.do(t, http.MethodPost, path, `{"vector":" CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N/E:X "}`, withCookie(tokenPentester))
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || got["vector"] != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" || got["score"] != 9.8 ||
		got["base_score"] != 9.8 || got["kind"] != "base" || got["rating"] != "critical" || got["version"] != "3.1" {
		t.Errorf("score = %d %s", rec.Code, rec.Body)
	}
	for vector, reason := range map[string]string{
		"CVSS:3.1/AV:N": "invalid",
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": "unsupported_version",
		strings.Repeat("A", 300):                       "too_long",
		"<script>":                                     "invalid",
	} {
		body, _ := json.Marshal(map[string]string{"vector": vector})
		rec := e.do(t, http.MethodPost, path, string(body), withCookie(tokenPentester))
		var p map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if rec.Code != http.StatusBadRequest || p["field"] != "vector" || p["reason"] != reason || strings.ContainsAny(rec.Body.String(), "<>") {
			t.Errorf("%q = %d %v", vector, rec.Code, p)
		}
	}
	if rec := e.do(t, http.MethodPost, path, `{"vector":"x","extra":1}`, withCookie(tokenPentester)); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown member = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodPost, path, `{"vector":"x"}`); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous = %d", rec.Code)
	}
}

func TestFindingErrors(t *testing.T) {
	t.Parallel()
	body := `{"title":"T","severity":"low"}`
	for _, c := range []struct {
		err    error
		status int
		check  func(map[string]any) bool
	}{
		{&findings.WarningsError{Warnings: []string{"asset.not_in_scope@1", "asset.out_of_scope@0"}}, http.StatusConflict, func(p map[string]any) bool {
			w, _ := p["warnings"].([]any)
			return p["code"] == codePreconditionsUnmet && len(w) == 2 && w[0] == "asset.not_in_scope@1"
		}},
		{&findings.FieldError{Field: "assets[2].value", Reason: "invalid"}, http.StatusBadRequest, func(p map[string]any) bool {
			return p["code"] == codeInvalidField && p["field"] == "assets[2].value" && p["reason"] == "invalid"
		}},
		{findings.ErrNotFound, http.StatusNotFound, func(map[string]any) bool { return true }},
		{findings.ErrTooMany, http.StatusConflict, func(p map[string]any) bool { return p["code"] == codeTooManyRecords }},
	} {
		e, ff := newFindingsEnv(t)
		ff.err = c.err
		rec := e.do(t, http.MethodPost, findingsBase, body, withCookie(tokenPentester))
		var p map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if rec.Code != c.status || !c.check(p) {
			t.Errorf("%v: %d %v", c.err, rec.Code, p)
		}
	}
	e, ff := newFindingsEnv(t)
	ff.err = findings.ErrVersionMismatch
	rec := e.do(t, http.MethodPut, findingsBase+"/"+scopedItem.String(), body, withCookie(tokenPentester), withHeader("If-Match", `"1"`))
	if rec.Code != http.StatusPreconditionFailed {
		t.Errorf("stale = %d", rec.Code)
	}
}

// TestFindingStatusRequests: the status route passes action, warnings and
// reason through with the If-Match version, and the answer carries the
// status, the approver and the editors (escaped).
func TestFindingStatusRequests(t *testing.T) {
	t.Parallel()
	e, ff := newFindingsEnv(t)
	path := findingsBase + "/" + scopedItem.String() + "/status"
	body := `{"action":"approve","acknowledge":["finding.translation_needed"],"reason":"checked"}`
	if rec := e.do(t, http.MethodPost, path, body, withCookie(tokenPentester)); rec.Code != http.StatusPreconditionRequired {
		t.Errorf("without If-Match = %d", rec.Code)
	}
	rec := e.do(t, http.MethodPost, path, body, withCookie(tokenPentester), withHeader("If-Match", `"7"`))
	if rec.Code != http.StatusOK || ff.version != 7 || ff.status.Action != "approve" || ff.status.Reason != "checked" ||
		strings.Join(ff.status.Acknowledge, ",") != "finding.translation_needed" {
		t.Fatalf("status = %d %s, input %+v", rec.Code, rec.Body, ff.status)
	}
	var got struct {
		Status    string `json:"status"`
		Approved  bool   `json:"approved"`
		Finalized struct {
			By struct {
				DisplayName string `json:"display_name"`
			} `json:"by"`
		} `json:"finalized"`
		Editors []map[string]any `json:"editors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "final" || !got.Approved || got.Finalized.By.DisplayName != "<i>rita</i>" || len(got.Editors) != 1 ||
		strings.ContainsAny(rec.Body.String(), "<>") {
		t.Errorf("finding = %s", rec.Body)
	}
	for _, bad := range []string{
		`{"action":"publish"}`,
		`{"action":"approve","acknowledge":[` + strings.TrimSuffix(strings.Repeat(`"a",`, maxStatusAcknowledge+1), ",") + `]}`,
		`{"action":"approve","extra":1}`,
	} {
		if rec := e.do(t, http.MethodPost, path, bad, withCookie(tokenPentester), withHeader("If-Match", `"7"`)); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", bad, rec.Code)
		}
	}
}

// TestFindingStatusErrors maps the status and lock errors to their codes.
func TestFindingStatusErrors(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{findings.ErrLocked, http.StatusConflict, codeFindingLocked},
		{findings.ErrInvalidStatusChange, http.StatusConflict, codeInvalidStatusChange},
		{findings.ErrApproverIsEditor, http.StatusConflict, codeApproverIsEditor},
		{findings.ErrTooManyComments, http.StatusConflict, codeTooManyRecords},
		{findings.ErrTooManyEngagementComments, http.StatusConflict, codeTooManyRecords},
		{findings.ErrNotCommentAuthor, http.StatusForbidden, codeNotCommentAuthor},
		{findings.ErrCommentNotFound, http.StatusNotFound, ""},
	} {
		e, ff := newFindingsEnv(t)
		ff.err = c.err
		rec := e.do(t, http.MethodPost, findingsBase+"/"+scopedItem.String()+"/status", `{"action":"finalize"}`,
			withCookie(tokenPentester), withHeader("If-Match", `"1"`))
		var p map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if rec.Code != c.status || (c.code != "" && p["code"] != c.code) {
			t.Errorf("%v: %d %v", c.err, rec.Code, p)
		}
	}
	// The lock also answers a content change.
	e, ff := newFindingsEnv(t)
	ff.err = findings.ErrLocked
	rec := e.do(t, http.MethodPut, findingsBase+"/"+scopedItem.String(), `{"title":"T","severity":"low"}`,
		withCookie(tokenPentester), withHeader("If-Match", `"1"`))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), codeFindingLocked) {
		t.Errorf("locked update = %d %s", rec.Code, rec.Body)
	}
}

// TestFindingComments: comments are listed as escaped JSON with their
// trees, created with a body only and deleted by ID.
func TestFindingComments(t *testing.T) {
	t.Parallel()
	e, ff := newFindingsEnv(t)
	path := findingsBase + "/" + scopedItem.String() + "/comments"
	rec := e.do(t, http.MethodGet, path, "", withCookie(tokenPentester))
	if rec.Code != http.StatusOK || strings.ContainsAny(rec.Body.String(), "<>") || !strings.Contains(rec.Body.String(), `"doc"`) {
		t.Errorf("list = %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(t, http.MethodPost, path, `{"body":"**ok**"}`, withCookie(tokenPentester)); rec.Code != http.StatusCreated || ff.comment != "**ok**" {
		t.Errorf("create = %d %s", rec.Code, rec.Body)
	}
	for _, bad := range []string{`{"body":"x","author":"me"}`, `{}`} {
		if rec := e.do(t, http.MethodPost, path, bad, withCookie(tokenPentester)); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", bad, rec.Code)
		}
	}
	cid := mustID("01900000-0000-7000-8000-0000000000c1")
	if rec := e.do(t, http.MethodDelete, path+"/"+cid.String(), "", withCookie(tokenPentester)); rec.Code != http.StatusNoContent || ff.deleted != cid {
		t.Errorf("delete = %d, deleted %v", rec.Code, ff.deleted)
	}
}

func TestMarkdownPreview(t *testing.T) {
	t.Parallel()
	e, _ := newFindingsEnv(t)
	rec := e.do(t, http.MethodPost, "/api/internal/markdown/preview", `{"markdown":"# Hi\n\n<script>alert(1)</script> [x](javascript:alert(1))"}`,
		withCookie(tokenPentester))
	if rec.Code != http.StatusOK || strings.ContainsAny(rec.Body.String(), "<>") {
		t.Fatalf("preview = %d %s", rec.Code, rec.Body)
	}
	var doc markdown.Node
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Type != markdown.TypeDocument || doc.Children[0].Type != markdown.TypeHeading {
		t.Errorf("tree = %+v %v", doc, err)
	}
	if strings.Contains(rec.Body.String(), `"href"`) {
		t.Errorf("a javascript: link became a link: %s", rec.Body)
	}
	long := `{"markdown":"` + strings.Repeat("x", findings.MaxMarkdown+1) + `"}`
	if rec := e.do(t, http.MethodPost, "/api/internal/markdown/preview", long, withCookie(tokenPentester)); rec.Code != http.StatusBadRequest {
		t.Errorf("too long = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodPost, "/api/internal/markdown/preview", `{"markdown":"x"}`); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous = %d", rec.Code)
	}
}
