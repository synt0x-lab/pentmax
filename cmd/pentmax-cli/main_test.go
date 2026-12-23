package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.yaml.in/yaml/v3"
)

var testToken = "pmx_" + strings.Repeat("A", 42) + "w"

const (
	engagementID = "01936d2e-0000-7000-8000-000000000001"
	findingID    = "01936d2e-0000-7000-8000-000000000002"
)

// fakeServer records requests and answers from handlers keyed by
// "METHOD path".
type fakeServer struct {
	t        *testing.T
	mu       sync.Mutex
	requests []recorded
	handlers map[string]http.HandlerFunc
}

type recorded struct {
	method, path, query string
	header              http.Header
	body                []byte
	contentLength       int64
}

func newFake(t *testing.T, handlers map[string]http.HandlerFunc) (*fakeServer, string) {
	t.Helper()
	f := &fakeServer{t: t, handlers: handlers}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), body, r.ContentLength})
		f.mu.Unlock()
		h, ok := handlers[r.Method+" "+r.URL.Path]
		if !ok {
			problem(w, http.StatusNotFound, `{"type":"about:blank","title":"Not Found","status":404}`)
			return
		}
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return f, srv.URL
}

func jsonReply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func problem(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

type outcome struct {
	code        int
	out, errOut string
}

func runCLI(t *testing.T, baseURL, stdin string, args ...string) outcome {
	t.Helper()
	env := map[string]string{envURL: baseURL, envToken: testToken}
	return runEnv(t, env, stdin, args...)
}

func runEnv(t *testing.T, env map[string]string, stdin string, args ...string) outcome {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(t.Context(), args, func(k string) string { return env[k] }, strings.NewReader(stdin), &out, &errOut)
	return outcome{code, out.String(), errOut.String()}
}

const findingJSON = `{"id":"` + findingID + `","title":"SQL injection","version":3,"status":"draft",
 "severity":"high","severity_source":"manual","severity_reason":"","cvss":null,"cwe":{"id":89,"name":"SQL Injection","warnings":[]},
 "description":"desc","impact":"imp","recommendation":"rec","references":"",
 "assets":[{"type":"host","value":"db.example.test","ports":"3306","coverage":"in_scope","acknowledged":false}]}`

func TestListEngagements(t *testing.T) {
	f, url := newFake(t, map[string]http.HandlerFunc{
		"GET /api/internal/engagements": jsonReply(200, `{"engagements":[{"id":"`+engagementID+
			`","name":"Web \u001b[31mtest\u202e","state":"active","client":{"name":"ACME"}}]}`),
	})
	r := runCLI(t, url, "", "engagements", "list")
	if r.code != exitOK {
		t.Fatalf("code %d: %s", r.code, r.errOut)
	}
	if !strings.Contains(r.out, engagementID) || !strings.Contains(r.out, "ACME") {
		t.Errorf("output: %q", r.out)
	}
	// Control and formatting characters from the server do not reach the
	// terminal.
	if strings.ContainsAny(r.out, "\x1b\u202e") {
		t.Errorf("output keeps control characters: %q", r.out)
	}
	req := f.requests[0]
	if got := req.header.Get("Authorization"); got != "Bearer "+testToken {
		t.Errorf("Authorization = %q", got)
	}
	if !strings.HasPrefix(req.header.Get("User-Agent"), "pentmax-cli/") {
		t.Errorf("User-Agent = %q", req.header.Get("User-Agent"))
	}
	if req.header.Get("Cookie") != "" {
		t.Error("a cookie was sent")
	}

	r = runCLI(t, url, "", "-json", "engagements", "list")
	if r.code != exitOK || !json.Valid([]byte(r.out)) {
		t.Errorf("-json: code %d, %q", r.code, r.out)
	}
}

func TestCreateFinding(t *testing.T) {
	f, url := newFake(t, map[string]http.HandlerFunc{
		"POST /api/internal/engagements/" + engagementID + "/findings": jsonReply(201, findingJSON),
	})
	dir := t.TempDir()
	desc := filepath.Join(dir, "desc.md")
	if err := os.WriteFile(desc, []byte("# Details\n\nThe *id* parameter."), 0o600); err != nil {
		t.Fatal(err)
	}
	from := `{"title":"from file","impact":"data loss","assets":[{"type":"host","value":"db.example.test"}]}`
	r := runCLI(t, url, from, "findings", "create", engagementID, "-from", "-",
		"-title", "SQL injection", "-severity", "HIGH", "-description", "@"+desc, "-references", "@@home",
		"-acknowledge", "asset.not_in_scope@0", "-reason", "agreed by mail")
	if r.code != exitOK {
		t.Fatalf("code %d: %s", r.code, r.errOut)
	}
	if !strings.Contains(r.out, findingID) || !strings.Contains(r.out, "version 3") {
		t.Errorf("output: %q", r.out)
	}
	var body map[string]any
	if err := json.Unmarshal(f.requests[0].body, &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"title": "SQL injection", "severity": "high", "description": "# Details\n\nThe *id* parameter.",
		"impact": "data loss", "references": "@home", "reason": "agreed by mail",
		"acknowledge": []any{"asset.not_in_scope@0"},
		"assets":      []any{map[string]any{"type": "host", "value": "db.example.test"}},
	}
	for k, v := range want {
		got, _ := json.Marshal(body[k])
		exp, _ := json.Marshal(v)
		if string(got) != string(exp) {
			t.Errorf("%s = %s, want %s", k, got, exp)
		}
	}
	for _, k := range []string{"cvss", "cwe"} {
		if _, ok := body[k]; ok {
			t.Errorf("%s sent without -%s", k, k)
		}
	}
}

func TestExportFindings(t *testing.T) {
	const file = "{\n  \"version\": \"2.1.0\"\n}\n"
	f, url := newFake(t, map[string]http.HandlerFunc{
		"GET /api/internal/engagements/" + engagementID + "/sarif": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/sarif+json")
			_, _ = io.WriteString(w, file)
		},
	})
	r := runCLI(t, url, "", "findings", "export", engagementID)
	if r.code != exitOK || r.out != file {
		t.Fatalf("code %d, output %q: %s", r.code, r.out, r.errOut)
	}
	if q := f.requests[0].query; q != "include_drafts=false" {
		t.Errorf("query = %q", q)
	}

	// An existing file that others can read is replaced by a private one.
	path := filepath.Join(t.TempDir(), "findings.sarif")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	r = runCLI(t, url, "", "findings", "export", engagementID, "-drafts", "-output", path)
	if r.code != exitOK || r.out != "" || !strings.Contains(r.errOut, "client data") {
		t.Fatalf("code %d, output %q: %s", r.code, r.out, r.errOut)
	}
	if q := f.requests[1].query; q != "include_drafts=true" {
		t.Errorf("query = %q", q)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != file {
		t.Errorf("file = %q, %v", b, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v", fi.Mode(), err)
	}
	if r := runCLI(t, url, "", "findings", "export", engagementID, "-output", filepath.Join(path, "no-directory")); r.code != exitError {
		t.Errorf("unwritable output: code %d", r.code)
	}
}

func TestCreateFindingRefusals(t *testing.T) {
	_, url := newFake(t, nil)
	for name, args := range map[string][]string{
		"no title":            {"findings", "create", engagementID},
		"acknowledge alone":   {"findings", "create", engagementID, "-title", "x", "-acknowledge", "a"},
		"unknown -from field": {"findings", "create", engagementID, "-from", "-"},
		"bad CWE":             {"findings", "create", engagementID, "-title", "x", "-cwe", "XSS"},
		"negative CWE":        {"findings", "create", engagementID, "-title", "x", "-cwe", "-79"},
		"bad identifier":      {"findings", "create", "nope", "-title", "x"},
	} {
		t.Run(name, func(t *testing.T) {
			r := runCLI(t, url, `{"title":"x","status":"final"}`, args...)
			if r.code == exitOK {
				t.Fatalf("accepted: %q", r.out)
			}
		})
	}
}

func TestUpdateFinding(t *testing.T) {
	path := "/api/internal/engagements/" + engagementID + "/findings/" + findingID
	f, url := newFake(t, map[string]http.HandlerFunc{
		"GET " + path: jsonReply(200, findingJSON),
		"PUT " + path: jsonReply(200, strings.Replace(findingJSON, `"version":3`, `"version":4`, 1)),
	})
	r := runCLI(t, url, "", "findings", "update", engagementID, findingID, "-version", "3", "-impact", "worse")
	if r.code != exitOK {
		t.Fatalf("code %d: %s", r.code, r.errOut)
	}
	put := f.requests[1]
	if put.method != http.MethodPut || put.header.Get("If-Match") != `"3"` {
		t.Fatalf("request %s If-Match %q", put.method, put.header.Get("If-Match"))
	}
	var body map[string]any
	_ = json.Unmarshal(put.body, &body)
	// Unchanged fields are sent as they were; the manual severity is kept.
	if body["impact"] != "worse" || body["description"] != "desc" || body["severity"] != "high" {
		t.Errorf("body: %s", put.body)
	}
	if assets, _ := json.Marshal(body["assets"]); string(assets) != `[{"ports":"3306","type":"host","value":"db.example.test"}]` {
		t.Errorf("assets: %s", assets)
	}
	// The server keeps a CWE that is not sent.
	if _, ok := body["cwe"]; ok {
		t.Errorf("cwe sent without -cwe: %s", put.body)
	}

	// A stale version is refused before anything is sent.
	n := len(f.requests)
	r = runCLI(t, url, "", "findings", "update", engagementID, findingID, "-version", "2", "-impact", "x")
	if r.code != exitError || !strings.Contains(r.errOut, "version 3") {
		t.Errorf("stale version: code %d, %q", r.code, r.errOut)
	}
	if len(f.requests) != n+1 {
		t.Error("a stale update was sent")
	}
	if r := runCLI(t, url, "", "findings", "update", engagementID, findingID, "-impact", "x"); r.code != exitUsage {
		t.Errorf("without -version: code %d", r.code)
	}
}

func TestFindingCWE(t *testing.T) {
	path := "/api/internal/engagements/" + engagementID + "/findings/" + findingID
	f, url := newFake(t, map[string]http.HandlerFunc{
		"GET " + path: jsonReply(200, findingJSON),
		"PUT " + path: jsonReply(200, findingJSON),
	})
	for _, c := range []struct {
		from string
		args []string
		want float64
	}{
		{"", []string{"-cwe", "79"}, 79},
		{"", []string{"-cwe", "cwe-79"}, 79},
		{"", []string{"-cwe", ""}, 0},
		{`{"cwe":352}`, []string{"-from", "-"}, 352},
		{`{"cwe":352}`, []string{"-from", "-", "-cwe", "CWE-79"}, 79},
	} {
		args := append([]string{"findings", "update", engagementID, findingID, "-version", "3"}, c.args...)
		if r := runCLI(t, url, c.from, args...); r.code != exitOK {
			t.Fatalf("%q: code %d: %s", c.args, r.code, r.errOut)
		}
		var body map[string]any
		if err := json.Unmarshal(f.requests[len(f.requests)-1].body, &body); err != nil {
			t.Fatal(err)
		}
		if body["cwe"] != c.want {
			t.Errorf("%q: cwe = %v, want %v", c.args, body["cwe"], c.want)
		}
	}
}

func TestUploadEvidence(t *testing.T) {
	path := "/api/internal/engagements/" + engagementID + "/findings/" + findingID + "/evidence"
	f, url := newFake(t, map[string]http.HandlerFunc{
		"POST " + path: jsonReply(201, `{"id":"01936d2e-0000-7000-8000-000000000003","number":2,"filename":"shot.png"}`),
	})
	file := filepath.Join(t.TempDir(), "shot.png")
	if err := os.WriteFile(file, []byte("not really a png"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, url, "", "evidence", "upload", engagementID, findingID, file)
	if r.code != exitOK {
		t.Fatalf("code %d: %s", r.code, r.errOut)
	}
	if !strings.Contains(r.out, "evidence:2") {
		t.Errorf("output: %q", r.out)
	}
	req := f.requests[0]
	if req.query != "filename=shot.png" || req.contentLength != 16 || string(req.body) != "not really a png" {
		t.Errorf("request: query %q, length %d, body %q", req.query, req.contentLength, req.body)
	}
	if r := runCLI(t, url, "", "evidence", "upload", engagementID, findingID, t.TempDir()); r.code != exitError {
		t.Errorf("a directory: code %d", r.code)
	}
}

func TestProblems(t *testing.T) {
	_, url := newFake(t, map[string]http.HandlerFunc{
		"POST /api/internal/engagements/" + engagementID + "/findings": func(w http.ResponseWriter, _ *http.Request) {
			problem(w, 409, `{"type":"about:blank","title":"Conflict","status":409,"code":"preconditions_unmet",`+
				`"detail":"warn\u001b[2J","warnings":["asset.out_of_scope@0"]}`)
		},
		"GET /api/internal/engagements": func(w http.ResponseWriter, _ *http.Request) {
			problem(w, 401, `{"type":"about:blank","title":"Unauthorized","status":401}`)
		},
		"GET /api/internal/engagements/" + engagementID: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		},
	})
	r := runCLI(t, url, "", "findings", "create", engagementID, "-title", "x")
	if r.code != exitError || !strings.Contains(r.errOut, "asset.out_of_scope@0") || !strings.Contains(r.errOut, "-acknowledge") {
		t.Errorf("409: %q", r.errOut)
	}
	if strings.Contains(r.errOut, "\x1b") {
		t.Error("escape sequence printed")
	}
	if r := runCLI(t, url, "", "engagements", "list"); !strings.Contains(r.errOut, "invalid, expired or revoked") {
		t.Errorf("401: %q", r.errOut)
	}
	// A redirect is not followed.
	if r := runCLI(t, url, "", "engagements", "get", engagementID); r.code != exitError || !strings.Contains(r.errOut, "302") {
		t.Errorf("redirect: code %d, %q", r.code, r.errOut)
	}
}

func TestConfiguration(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, url := newFake(t, map[string]http.HandlerFunc{
		"GET /api/internal/engagements": jsonReply(200, `{"engagements":[]}`),
	})
	for name, tc := range map[string]struct {
		env  map[string]string
		args []string
		want int
	}{
		"token file":             {map[string]string{envURL: url, envTokenFile: tokenFile}, nil, exitOK},
		"token file flag":        {map[string]string{envURL: url}, []string{"-token-file", tokenFile}, exitOK},
		"url flag":               {map[string]string{envToken: testToken}, []string{"-url", url}, exitOK},
		"both token sources":     {map[string]string{envURL: url, envToken: testToken, envTokenFile: tokenFile}, nil, exitUsage},
		"no token":               {map[string]string{envURL: url}, nil, exitUsage},
		"malformed token":        {map[string]string{envURL: url, envToken: "pmx_short"}, nil, exitUsage},
		"no url":                 {map[string]string{envToken: testToken}, nil, exitUsage},
		"token as a flag":        {map[string]string{envURL: url}, []string{"-token", testToken}, exitUsage},
		"remote http":            {map[string]string{envURL: "http://pentmax.example.com", envToken: testToken}, nil, exitUsage},
		"missing token file":     {map[string]string{envURL: url, envTokenFile: filepath.Join(dir, "none")}, nil, exitUsage},
		"unknown command":        {map[string]string{envURL: url, envToken: testToken}, []string{"findings", "delete"}, exitUsage},
		"missing subcommand":     {map[string]string{envURL: url, envToken: testToken}, []string{"findings"}, exitUsage},
		"extra argument":         {map[string]string{envURL: url, envToken: testToken}, []string{"engagements", "list", "x"}, exitUsage},
		"help needs no settings": {nil, []string{"help"}, exitOK},
	} {
		t.Run(name, func(t *testing.T) {
			// Cases without a command list the engagements.
			args := tc.args
			if !slices.Contains(args, "findings") && !slices.Contains(args, "help") && !slices.Contains(args, "engagements") {
				args = append(slices.Clone(args), "engagements", "list")
			}
			if r := runEnv(t, tc.env, "", args...); r.code != tc.want {
				t.Errorf("code %d, want %d: %s", r.code, tc.want, r.errOut)
			}
		})
	}
}

func TestParseBaseURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://pentmax.example.com":  "https://pentmax.example.com",
		"https://pentmax.example.com/": "https://pentmax.example.com",
		"http://localhost:8080":        "http://localhost:8080",
		"http://127.0.0.1:8080":        "http://127.0.0.1:8080",
		"http://[::1]:8080":            "http://[::1]:8080",
		"http://pentmax.example.com":   "",
		"http://localhost.evil.test":   "",
		"https://u:p@pentmax.example":  "",
		"https://pentmax.example/app":  "",
		"https://pentmax.example/?a=1": "",
		"ftp://pentmax.example":        "",
		"pentmax.example":              "",
		"":                             "",
	} {
		got, err := parseBaseURL(raw)
		if (err == nil) != (want != "") || got != want {
			t.Errorf("parseBaseURL(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
}

func TestValidTokenForm(t *testing.T) {
	for token, want := range map[string]bool{
		testToken: true,
		"pmx_" + strings.Repeat("-_aZ09", 7) + "x": true,
		"pmx_" + strings.Repeat("A", 42):           false,
		"pmx_" + strings.Repeat("A", 44):           false,
		"pmy_" + strings.Repeat("A", 43):           false,
		"pmx_" + strings.Repeat("A", 42) + "=":     false,
		"pmx_" + strings.Repeat("A", 42) + "+":     false,
	} {
		if got := validTokenForm(token); got != want {
			t.Errorf("validTokenForm(%q) = %v", token, got)
		}
	}
}

// TestUsageNamesEveryCommand keeps the help text in step with the commands.
func TestUsageNamesEveryCommand(t *testing.T) {
	for _, name := range sortedCommands() {
		if !strings.Contains(usageText, "  "+name) {
			t.Errorf("usage does not mention %q", name)
		}
	}
}

// TestClientCoversTokenOperations: the generated client holds exactly the
// operations of the contract that accept a token.
func TestClientCoversTokenOperations(t *testing.T) {
	var contract struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	readYAML(t, "../../api/internal.openapi.yaml", &contract)
	var want []string
	for _, item := range contract.Paths {
		for key, node := range item {
			if key == "parameters" { // path-level parameters, not an operation
				continue
			}
			var op struct {
				OperationID string `yaml:"operationId"`
				TokenScope  string `yaml:"x-token-scope"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatal(err)
			}
			if op.TokenScope != "" {
				want = append(want, op.OperationID)
			}
		}
	}
	var config struct {
		OutputOptions struct {
			Include []string `yaml:"include-operation-ids"`
		} `yaml:"output-options"`
	}
	readYAML(t, "../../api/internalclient.oapi-codegen.yaml", &config)
	got := slices.Clone(config.OutputOptions.Include)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("client operations %v, token operations of the contract %v", got, want)
	}
}

func readYAML(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// sortedCommands lists the command names.
func sortedCommands() []string {
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}
