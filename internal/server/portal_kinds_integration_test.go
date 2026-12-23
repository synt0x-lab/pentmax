//go:build integration

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/reports"
)

// portalKind holds the fixtures of one portal object kind for
// TestPortalRoutesOnTheRealStack. A portal kind
// without an entry fails the test: a new portal route cannot go unchecked.
type portalKind struct {
	// param is the route parameter of the kind's object below the
	// engagement ("" when the routes address the engagement only).
	param string
	// The object on the own engagement, on the foreign client's engagement
	// and on the own draft (zero: a random ID is used).
	own, foreign, draft id.ID
	// body is the request body by method.
	body map[string]string
	// etag returns the current ETag of the own object (routes that change it
	// need If-Match).
	etag func(t *testing.T) string
	// status is the expected status of the own request by method.
	status map[string]int
	// secret must never appear in a response.
	secret string
	// after runs the kind's own checks once every route has run.
	after func(t *testing.T)
}

// portalKinds builds the fixtures of every portal object kind. The client's
// own engagement and the foreign one are in testing; carol is the full
// session of the own client's portal user.
func (s *stack) portalKinds(t *testing.T, carol string, own, foreign, draft id.ID) map[string]*portalKind {
	t.Helper()
	kinds := map[string]*portalKind{}

	kinds["engagement (portal)"] = &portalKind{status: map[string]int{http.MethodGet: http.StatusOK}}

	// Questionnaires: sent through the API where the engagement is active,
	// written directly into the draft.
	tpl := s.created(t, s.admin, "/api/internal/questionnaire-templates", `{"schema":`+jsonText(t, questionnaire.Example())+`}`)
	q := &portalKind{param: "questionnaireId", draft: s.insertQuestionnaire(t, draft, false)}
	q.own = s.created(t, s.admin, "/api/internal/engagements/"+own.String()+"/questionnaires", `{"template_id":"`+tpl.String()+`"}`)
	q.foreign = s.created(t, s.admin, "/api/internal/engagements/"+foreign.String()+"/questionnaires", `{"template_id":"`+tpl.String()+`"}`)
	q.body = map[string]string{
		http.MethodPut:  `{"answers":{"environment":"Test"}}`,
		http.MethodPost: `{"answers":{"applications":["https://app.example.test/"],"environment":"Test","contact_during_test":"Carol"}}`,
	}
	q.etag = func(t *testing.T) string { return s.questionnaireETag(t, q.own) }
	q.status = map[string]int{http.MethodGet: http.StatusOK, http.MethodPut: http.StatusOK, http.MethodPost: http.StatusOK}
	q.after = func(t *testing.T) {
		var state string
		if err := s.db.QueryRowContext(t.Context(), "SELECT state FROM questionnaires WHERE id = ?", q.own).Scan(&state); err != nil ||
			state != "submitted" {
			t.Errorf("own questionnaire = %s (%v), want submitted", state, err)
		}
	}
	kinds["questionnaire (portal)"] = q

	// The vault: the client's own entry given through the portal (only
	// those can be changed there), the foreign one by the team.
	const planted = "portal-canary-value-5d1"
	entry := `{"label":"VPN","kind":"password","secret":"` + planted + `"}`
	v := &portalKind{param: "entryId", secret: planted}
	v.own = s.createdPortal(t, carol, "/api/portal/engagements/"+own.String()+"/vault", entry)
	v.foreign = s.created(t, s.admin, "/api/internal/engagements/"+foreign.String()+"/vault", entry)
	v.body = map[string]string{http.MethodPost: entry, http.MethodPut: `{"label":"VPN 2","kind":"password"}`}
	v.etag = func(t *testing.T) string {
		var n int
		if err := s.db.QueryRowContext(t.Context(), "SELECT version FROM vault_entries WHERE id = ?", v.own).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`"%d"`, n)
	}
	v.status = map[string]int{
		http.MethodGet: http.StatusOK, http.MethodPost: http.StatusCreated,
		http.MethodPut: http.StatusOK, http.MethodDelete: http.StatusNoContent,
	}
	kinds["vault (portal)"] = v

	// Findings: a finding on both engagements, recorded in the
	// published versions below, and one on the own engagement that only the
	// unpublished version contains. The draft has none: a random ID.
	const finding = `{"title":"Stored XSS","severity":"high","cwe":79,"description":"Details."}`
	f := &portalKind{param: "findingId"}
	f.own = s.findingFromVulnatrix(t, own)
	f.foreign = s.created(t, s.admin, "/api/internal/engagements/"+foreign.String()+"/findings", finding)
	f.body = map[string]string{http.MethodPost: `{"status":"fix_reported","note":"Fixed in 2.4.1."}`}
	f.etag = func(t *testing.T) string {
		var n int
		if err := s.db.QueryRowContext(t.Context(), "SELECT remediation_version FROM findings WHERE id = ?", f.own).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`"%d"`, n)
	}
	f.status = map[string]int{http.MethodGet: http.StatusOK, http.MethodPost: http.StatusOK}
	kinds["finding (portal)"] = f

	// Reports: a published final version on both engagements and an
	// unpublished one on the own engagement. Publication needs reporting;
	// the engagements go back to testing for the other kinds' changes.
	r := &portalKind{param: "reportId", status: map[string]int{http.MethodGet: http.StatusOK}}
	for _, eid := range []id.ID{own, foreign} {
		base := "/api/internal/engagements/" + eid.String()
		rid := s.readyReport(t, base)
		if code, out := s.do(t, s.admin, http.MethodPost, base+"/reports/"+rid.String()+"/finalize", "",
			[]byte(`{"acknowledge":["`+reports.WarnFindingsNotFinal+`"],"reason":"The finding is a draft."}`), `"2"`); code != http.StatusOK {
			t.Fatalf("finalize = %d %s", code, out)
		}
		s.setState(t, eid, "reporting")
		if code, out := s.do(t, s.admin, http.MethodPost, base+"/reports/"+rid.String()+"/publish", "", nil, ""); code != http.StatusOK {
			t.Fatalf("publish = %d %s", code, out)
		}
		s.setState(t, eid, "testing")
		if eid == own {
			r.own = rid
		} else {
			r.foreign = rid
		}
	}
	hidden := s.created(t, s.admin, "/api/internal/engagements/"+own.String()+"/findings", `{"title":"Not yet reported","severity":"low","description":"Details."}`)
	unpublished := s.readyReport(t, "/api/internal/engagements/"+own.String())
	f.after = func(t *testing.T) {
		// A finding only an unpublished version contains is not there.
		base := "/api/portal/engagements/" + own.String() + "/findings"
		code, out := s.do(t, carol, http.MethodGet, base+"/"+hidden.String(), "", nil, "")
		mCode, mOut := s.do(t, carol, http.MethodGet, base+"/"+mustNewID(t).String(), "", nil, "")
		if code != http.StatusNotFound || mCode != http.StatusNotFound || stripRequestID(t, out) != stripRequestID(t, mOut) {
			t.Errorf("unpublished finding = %d %s, missing = %d %s; want identical 404s", code, out, mCode, mOut)
		}
		code, out = s.do(t, carol, http.MethodGet, base, "", nil, "")
		if code != http.StatusOK || strings.Contains(string(out), hidden.String()) || !strings.Contains(string(out), f.own.String()) ||
			strings.Contains(string(out), "description") || strings.Contains(strings.ToLower(string(out)), "cwe") {
			t.Errorf("finding list = %d %s", code, out)
		}
		// The client changed the remediation and nothing else.
		var status, title string
		var version int
		if err := s.db.QueryRowContext(t.Context(), "SELECT remediation_status, title, version FROM findings WHERE id = ?", f.own).
			Scan(&status, &title, &version); err != nil || status != "fix_reported" || title != "Stored XSS" || version != 1 {
			t.Errorf("own finding = %s %q v%d (%v)", status, title, version, err)
		}
	}
	r.after = func(t *testing.T) {
		contentPath := func(rid id.ID) string {
			return "/api/portal/engagements/" + own.String() + "/reports/" + rid.String() + "/content"
		}
		code, out := s.do(t, carol, http.MethodGet, contentPath(unpublished), "", nil, "")
		mCode, mOut := s.do(t, carol, http.MethodGet, contentPath(mustNewID(t)), "", nil, "")
		if code != http.StatusNotFound || mCode != http.StatusNotFound || stripRequestID(t, out) != stripRequestID(t, mOut) {
			t.Errorf("unpublished report = %d %s, missing = %d %s; want identical 404s", code, out, mCode, mOut)
		}
		code, out = s.do(t, carol, http.MethodGet, "/api/portal/engagements/"+own.String()+"/reports", "", nil, "")
		if code != http.StatusOK || strings.Contains(string(out), unpublished.String()) {
			t.Errorf("report list = %d %s; must not list the unpublished version", code, out)
		}
		// The own version's PDF and DOCX were downloaded once each.
		for rid, want := range map[id.ID]int{r.own: 1, r.foreign: 0} {
			for _, format := range []string{"pdf", "docx"} {
				var n int
				if err := s.db.QueryRowContext(t.Context(),
					"SELECT COUNT(*) FROM report_downloads WHERE report_version_id = ? AND surface = 'portal' AND format = ?",
					rid, format).Scan(&n); err != nil || n != want {
					t.Errorf("portal %s downloads of %s = %d (%v), want %d", format, rid, n, err, want)
				}
			}
		}
		// The list shows the DOCX and who downloaded which document.
		if code, out := s.do(t, carol, http.MethodGet, "/api/portal/engagements/"+own.String()+"/reports", "", nil, ""); code != http.StatusOK ||
			!strings.Contains(string(out), `"docx_sha256"`) || !strings.Contains(string(out), `"format":"docx"`) {
			t.Errorf("report list = %d %s; want the DOCX and its download", code, out)
		}
	}
	kinds["report (portal)"] = r

	// Retest rounds: created by the team on both engagements after
	// delivery, then back in testing. Both POST routes answer 409 then: no new
	// round in testing, and the client withdraws only its own requests. The
	// client's request and withdrawal run in after.
	rt := &portalKind{param: "retestId"}
	for _, eid := range []id.ID{own, foreign} {
		s.setState(t, eid, "delivered")
	}
	rt.own = s.created(t, s.admin, "/api/internal/engagements/"+own.String()+"/retests", `{"finding_ids":["`+f.own.String()+`"]}`)
	rt.foreign = s.created(t, s.admin, "/api/internal/engagements/"+foreign.String()+"/retests", `{"finding_ids":["`+f.foreign.String()+`"]}`)
	for _, eid := range []id.ID{own, foreign} {
		s.setState(t, eid, "testing")
	}
	rt.body = map[string]string{http.MethodPost: `{"finding_ids":["` + f.own.String() + `"]}`}
	rt.etag = func(t *testing.T) string { return s.retestETag(t, rt.own) }
	rt.status = map[string]int{http.MethodGet: http.StatusOK, http.MethodPost: http.StatusConflict}
	rt.after = func(t *testing.T) {
		ibase := "/api/internal/engagements/" + own.String() + "/retests/"
		if code, out := s.do(t, s.admin, http.MethodPost, ibase+rt.own.String()+"/decline", "",
			[]byte(`{"reason":"Next release first."}`), s.retestETag(t, rt.own)); code != http.StatusOK {
			t.Fatalf("decline = %d %s", code, out)
		}
		s.setState(t, own, "delivered")
		defer s.setState(t, own, "testing")
		pbase := "/api/portal/engagements/" + own.String() + "/retests"
		rid := s.createdPortal(t, carol, pbase, `{"finding_ids":["`+f.own.String()+`"],"note":"Fixed in 2.5."}`)
		code, out := s.do(t, carol, http.MethodGet, pbase, "", nil, "")
		if code != http.StatusOK || !strings.Contains(string(out), "Next release first.") || !strings.Contains(string(out), "Fixed in 2.5.") {
			t.Errorf("portal rounds = %d %s", code, out)
		}
		if code, out := s.do(t, carol, http.MethodPost, pbase+"/"+rid.String()+"/withdraw", "", nil, s.retestETag(t, rid)); code != http.StatusOK ||
			!strings.Contains(string(out), `"cancelled"`) {
			t.Errorf("withdrawal = %d %s", code, out)
		}
		var state string
		if err := s.db.QueryRowContext(t.Context(), "SELECT state FROM retests WHERE id = ?", rt.foreign).Scan(&state); err != nil ||
			state != "requested" {
			t.Errorf("foreign round = %s (%v)", state, err)
		}
	}
	kinds["retest (portal)"] = rt

	for k := range portalObjectKinds {
		if kinds[k] == nil {
			t.Fatalf("portal kind %q has no fixtures; extend portalKinds", k)
		}
	}
	return kinds
}

// retestETag returns the current ETag of a retest round.
func (s *stack) retestETag(t *testing.T, rid id.ID) string {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(t.Context(), "SELECT version FROM retests WHERE id = ?", rid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`"%d"`, n)
}

// createdPortal POSTs body as a portal user and returns the new object's ID.
func (s *stack) createdPortal(t *testing.T, token, target, body string) id.ID {
	t.Helper()
	code, out := s.do(t, token, http.MethodPost, target, "", []byte(body), "")
	var v struct {
		ID id.ID `json:"id"`
	}
	if code != http.StatusCreated || json.Unmarshal(out, &v) != nil {
		t.Fatalf("POST %s = %d %s", target, code, out)
	}
	return v.ID
}

// vulnatrixCanary is in everything internal that a finding from Vulnatrix
// carries: its ID, its release and its internal note. No portal response may
// hold it.
const vulnatrixCanary = "vxcanary"

// findingFromVulnatrix imports a release with one finding and creates a finding
// from its template.
func (s *stack) findingFromVulnatrix(t *testing.T, eid id.ID) id.ID {
	t.Helper()
	dataset := `{"schemaVersion":"1.0.0","datasetVersion":"7.7.7-vxcanary","cweVersion":"5.0","findings":[{"id":"VX-VXCANARY-07",` +
		`"title":"Stored XSS","summary":"Summary.","description":"Details.","impact":"I.","remediation":"R.",` +
		`"references":[{"title":"CWE","url":"https://cwe.mitre.org/"}],"cwe":{"primary":79,"rationale":"vxcanary rationale"},` +
		`"typicalCvss":{"vector":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","rationale":"vxcanary typical"},` +
		`"review":{"status":"approved"}}]}`
	schema := `{"$schema":"https://json-schema.org/draft/2020-12/schema"}`
	files, err := json.Marshal(map[string][]byte{
		"dataset": []byte(dataset), "schema": []byte(schema),
		"checksums": fmt.Appendf(nil, "%x  vulnatrix.json\n%x  vulnatrix.schema.json\n", sha256.Sum256([]byte(dataset)), sha256.Sum256([]byte(schema))),
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, out := s.do(t, s.admin, http.MethodPost, "/api/internal/library/vulnatrix/import", "",
		[]byte(`{"signature_confirmed":true,"items":[{"id":"VX-VXCANARY-07","action":"create","severity":"high"}],"files":`+string(files)+`}`), ""); code != http.StatusOK {
		t.Fatalf("import = %d %s", code, out)
	}
	var list struct {
		Items []struct {
			ID          id.ID  `json:"id"`
			VulnatrixID string `json:"vulnatrix_id"`
		} `json:"items"`
	}
	code, out := s.do(t, s.admin, http.MethodGet, "/api/internal/library/templates", "", nil, "")
	if code != http.StatusOK || json.Unmarshal(out, &list) != nil {
		t.Fatalf("library = %d %s", code, out)
	}
	var tid id.ID
	for _, it := range list.Items {
		if it.VulnatrixID == "VX-VXCANARY-07" {
			tid = it.ID
		}
	}
	base := "/api/internal/engagements/" + eid.String() + "/findings"
	fid := s.created(t, s.admin, base+"/from-template", `{"template_id":"`+tid.String()+`"}`)
	// Internal users see all of it, so the portal check below is not empty.
	if _, out := s.do(t, s.admin, http.MethodGet, base+"/"+fid.String(), "", nil, ""); bytes.Count(out, []byte("vxcanary")) != 3 ||
		!bytes.Contains(out, []byte("VX-VXCANARY-07")) {
		t.Fatalf("internal finding = %s", out)
	}
	// The SARIF export has the finding, but neither its origin nor the note.
	sarif := "/api/internal/engagements/" + eid.String() + "/sarif?include_drafts=true"
	if code, out := s.do(t, s.admin, http.MethodGet, sarif, "", nil, ""); code != http.StatusOK || !bytes.Contains(out, []byte(fid.String())) ||
		bytes.Contains(bytes.ToLower(out), []byte("vxcanary")) || bytes.Contains(out, []byte("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H")) {
		t.Fatalf("SARIF export = %d %s", code, out)
	}
	return fid
}

var routeParam = regexp.MustCompile(`\{(\w+)\}`)

// checkPortalRoutes runs the common checks on every route of every portal
// kind: reads first, then changes, deletions last (they remove the own
// object). Own succeeds; foreign and missing answer the same 404, also as a
// child of the own engagement; the draft and an internal account get 404;
// changes need the current version (428, 412). No response carries a
// foreign ID, a kind's secret or the Vulnatrix origin of a finding.
func (s *stack) checkPortalRoutes(t *testing.T, carol string, own, foreign, draft id.ID, kinds map[string]*portalKind) {
	t.Helper()
	type route struct{ kind, method, path string }
	var routes []route
	seen := map[string]int{}
	for _, r := range s.srv.Routes() {
		k := routeObjects[r.Pattern]
		if !portalObjectKinds[k] {
			continue
		}
		method, path, _ := strings.Cut(r.Pattern, " ")
		for _, p := range routeParam.FindAllStringSubmatch(path, -1) {
			if p[1] != "engagementId" && p[1] != kinds[k].param {
				t.Fatalf("route %s: parameter {%s} is not filled by kind %q; extend portalKinds", r.Pattern, p[1], k)
			}
		}
		if !strings.Contains(path, "{engagementId}") {
			t.Fatalf("route %s: a portal object route without {engagementId}; extend this test", r.Pattern)
		}
		if _, ok := kinds[k].status[method]; !ok {
			t.Fatalf("route %s: kind %q has no expected status for %s", r.Pattern, k, method)
		}
		routes = append(routes, route{k, method, path})
		seen[k]++
	}
	for k := range portalObjectKinds {
		if seen[k] == 0 {
			t.Errorf("portal kind %q has no route", k)
		}
	}
	rank := map[string]int{http.MethodGet: 0, http.MethodPut: 1, http.MethodPost: 2, http.MethodDelete: 3}
	slices.SortStableFunc(routes, func(a, b route) int {
		if d := rank[a.method] - rank[b.method]; d != 0 {
			return d
		}
		return strings.Compare(a.kind+a.path, b.kind+b.path)
	})

	for _, r := range routes {
		k := kinds[r.kind]
		pattern := r.method + " " + r.path
		hasChild := k.param != "" && strings.Contains(r.path, "{"+k.param+"}")
		target := func(eid, child id.ID) string {
			p := strings.Replace(r.path, "{engagementId}", eid.String(), 1)
			if hasChild {
				p = strings.Replace(p, "{"+k.param+"}", child.String(), 1)
			}
			return p
		}
		var body []byte
		if b, ok := k.body[r.method]; ok {
			body = []byte(b)
		}
		send := func(token string, eid, child id.ID, ifMatch string) (int, []byte) {
			return s.do(t, token, r.method, target(eid, child), "", body, ifMatch)
		}
		needsVersion := r.method != http.MethodGet && hasChild
		ownMatch := ""
		if needsVersion {
			if code, _ := send(carol, own, k.own, ""); code != http.StatusPreconditionRequired {
				t.Errorf("%s without If-Match = %d, want 428", pattern, code)
			}
			if code, _ := send(carol, own, k.own, `"999"`); code != http.StatusPreconditionFailed {
				t.Errorf("%s with a stale version = %d, want 412", pattern, code)
			}
			ownMatch = k.etag(t)
		}
		match := ""
		if needsVersion {
			match = `"1"`
		}
		same404 := func(what string, a, b func() (int, []byte)) {
			aCode, aOut := a()
			bCode, bOut := b()
			if aCode != http.StatusNotFound || bCode != http.StatusNotFound || stripRequestID(t, aOut) != stripRequestID(t, bOut) {
				t.Errorf("%s %s = %d %s, missing = %d %s; want identical 404s", pattern, what, aCode, aOut, bCode, bOut)
			}
		}
		same404("foreign", func() (int, []byte) { return send(carol, foreign, k.foreign, match) },
			func() (int, []byte) { return send(carol, mustNewID(t), mustNewID(t), match) })
		if hasChild {
			same404("own engagement, foreign object", func() (int, []byte) { return send(carol, own, k.foreign, match) },
				func() (int, []byte) { return send(carol, own, mustNewID(t), match) })
		}
		draftChild := k.draft
		if draftChild == (id.ID{}) {
			draftChild = mustNewID(t)
		}
		if code, _ := send(carol, draft, draftChild, match); code != http.StatusNotFound {
			t.Errorf("%s on the draft = %d, want 404", pattern, code)
		}
		if code, _ := send(s.admin, own, k.own, ownMatch); code != http.StatusNotFound {
			t.Errorf("%s as admin = %d, want 404", pattern, code)
		}

		code, out := send(carol, own, k.own, ownMatch)
		if code != k.status[r.method] {
			t.Errorf("%s own = %d %.200s, want %d", pattern, code, out, k.status[r.method])
		}
		for _, leak := range []string{foreign.String(), draft.String(), k.foreign.String()} {
			if k.foreign == (id.ID{}) && leak == k.foreign.String() {
				continue
			}
			if bytes.Contains(out, []byte(leak)) {
				t.Errorf("%s own response mentions %s: %.200s", pattern, leak, out)
			}
		}
		if bytes.Contains(bytes.ToLower(out), []byte(vulnatrixCanary)) {
			t.Errorf("%s shows where a finding comes from: %.200s", pattern, out)
		}
		if k.secret != "" && bytes.Contains(out, []byte(k.secret)) {
			t.Errorf("%s returned the secret", pattern)
		}
	}
}

func sortedKindNames(kinds map[string]*portalKind) []string {
	out := make([]string, 0, len(kinds))
	for k := range kinds {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
