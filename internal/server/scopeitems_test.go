package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// fakeScope answers with the error chosen by the test and records inputs.
type fakeScope struct {
	err     error
	input   scope.Input
	version uint32
	dryRun  bool
	csv     string
}

func (f *fakeScope) List(context.Context, policy.InternalScope, id.ID) (scope.List, error) {
	if f.err != nil {
		return scope.List{}, f.err
	}
	return scope.List{
		Items: []scope.Item{{ID: scopedItem, Type: scope.TypeCIDR, Value: "10.0.0.0/24", InScope: true, Version: 3}},
		Warnings: []scope.Warning{{
			Code: scope.WarnExclusion, InScope: scope.Ref{ID: scopedItem}, OutOfScope: scope.Ref{ID: scopedOwn},
		}},
	}, nil
}

func (f *fakeScope) Create(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, in scope.Input) (scope.Item, error) {
	f.input = in
	return scope.Item{ID: scopedItem, Type: scope.Type(in.Type), Value: in.Value, Version: 1}, f.err
}

func (f *fakeScope) Update(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32, in scope.Input) (scope.Item, error) {
	f.input, f.version = in, v
	return scope.Item{ID: scopedItem, Type: scope.Type(in.Type), Value: in.Value, Version: v + 1}, f.err
}

func (f *fakeScope) Delete(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, v uint32) error {
	f.version = v
	return f.err
}

func (f *fakeScope) Import(_ context.Context, _ policy.InternalScope, _ audit.Actor, _ id.ID, csv string, dryRun bool) (scope.ImportResult, error) {
	f.csv, f.dryRun = csv, dryRun
	if f.err != nil {
		return scope.ImportResult{}, f.err
	}
	rows, _ := scope.ParseCSV(csv)
	return scope.ImportResult{Applied: !dryRun, Rows: rows, Warnings: []scope.Warning{
		{Code: scope.WarnConflict, InScope: scope.Ref{Row: 2}, OutOfScope: scope.Ref{ID: scopedOwn}},
	}}, nil
}

func newScopeEnv(t *testing.T) (*authEnv, *fakeScope) {
	t.Helper()
	fake := newFakeAuth()
	fake.sessions[tokenPentester] = identity.Principal{
		UserID: testUserID, Email: "pete@example.test", Role: identity.RolePentester, State: identity.StateFull,
	}
	fs := &fakeScope{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Scope: fs, SPA: testSPA(),
	})
	return &authEnv{h: s.Handler(), fake: fake, srv: s}, fs
}

var scopeBase = "/api/internal/engagements/" + scopedOwn.String() + "/scope"

func TestScopeRepresentation(t *testing.T) {
	t.Parallel()
	e, fs := newScopeEnv(t)

	rec := e.do(t, http.MethodGet, scopeBase, "", withCookie(tokenPentester))
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Items    []map[string]any `json:"items"`
		Warnings []map[string]any `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0]["type"] != "cidr" || list.Items[0]["ports"] != "" {
		t.Errorf("items = %v", list.Items)
	}
	w := list.Warnings[0]
	if w["code"] != "exclusion" || w["in_scope"].(map[string]any)["id"] != scopedItem.String() {
		t.Errorf("warning = %v", w)
	}
	if _, hasRow := w["in_scope"].(map[string]any)["row"]; hasRow {
		t.Errorf("a stored item is referred to by row: %v", w)
	}

	rec = e.do(t, http.MethodPost, scopeBase, `{"type":"ip","value":" 10.0.0.1 ","in_scope":false,"ports":"22"}`, withCookie(tokenPentester))
	if rec.Code != http.StatusCreated || rec.Header().Get("ETag") != `"1"` {
		t.Errorf("create = %d %q", rec.Code, rec.Header().Get("ETag"))
	}
	if fs.input != (scope.Input{Type: "ip", Value: " 10.0.0.1 ", Ports: "22"}) {
		t.Errorf("input = %+v", fs.input)
	}

	// Import: the CSV travels in JSON; a dry run is passed through.
	rec = e.do(t, http.MethodPost, scopeBase+"/import", `{"csv":"type,value,in_scope\ncidr,10.0.0.5/24,yes\n","dry_run":true}`, withCookie(tokenPentester))
	if rec.Code != http.StatusOK || !fs.dryRun {
		t.Fatalf("import = %d %s", rec.Code, rec.Body)
	}
	var res struct {
		Applied  bool             `json:"applied"`
		Rows     []map[string]any `json:"rows"`
		Warnings []map[string]any `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Applied || len(res.Rows) != 1 || res.Rows[0]["value"] != "10.0.0.0/24" || res.Rows[0]["normalized"] != true ||
		res.Warnings[0]["in_scope"].(map[string]any)["row"] != float64(2) {
		t.Errorf("import result = %+v", res)
	}

	// The CSRF rule admits JSON bodies only; a raw CSV upload is refused.
	if rec := e.do(t, http.MethodPost, scopeBase+"/import", "type,value,in_scope\n", withCookie(tokenPentester),
		withHeader("Content-Type", "text/csv")); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/csv body = %d", rec.Code)
	}
}

func TestScopeChangesRequireIfMatch(t *testing.T) {
	t.Parallel()
	e, fs := newScopeEnv(t)

	item := scopeBase + "/" + scopedItem.String()
	body := `{"type":"ip","value":"10.0.0.1","in_scope":true}`
	if rec := e.do(t, http.MethodPut, item, body, withCookie(tokenPentester)); rec.Code != http.StatusPreconditionRequired {
		t.Errorf("PUT without If-Match = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodDelete, item, "", withCookie(tokenPentester), withHeader("If-Match", "*")); rec.Code != http.StatusBadRequest {
		t.Errorf("DELETE with * = %d", rec.Code)
	}
	rec := e.do(t, http.MethodPut, item, body, withCookie(tokenPentester), withHeader("If-Match", `"7"`))
	if rec.Code != http.StatusOK || fs.version != 7 || rec.Header().Get("ETag") != `"8"` {
		t.Errorf("PUT = %d, version %d, ETag %q", rec.Code, fs.version, rec.Header().Get("ETag"))
	}
}

func TestScopeErrors(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err           error
		status        int
		code, field   string
		reason        string
		rows          int
		importInstead bool
		listInstead   bool
	}{
		"field":     {err: &scope.FieldError{Field: "ports", Reason: scope.ReasonPortsNotAllowed}, status: 400, code: "invalid_field", field: "ports", reason: "ports_not_allowed"},
		"duplicate": {err: scope.ErrDuplicate, status: 409, code: "duplicate", field: "value"},
		"full":      {err: scope.ErrScopeFull, status: 409, code: "scope_full"},
		"not found": {err: scope.ErrNotFound, status: 404},
		"stale":     {err: scope.ErrVersionMismatch, status: 412, code: "version_mismatch"},
		"list 404":  {err: scope.ErrNotFound, status: 404, listInstead: true},
		"bad rows": {
			err:    &scope.ImportError{Rows: []scope.RowError{{Row: 3, Field: "value", Reason: "invalid"}, {Row: 5, Field: "in_scope", Reason: "invalid"}}},
			status: 400, code: "invalid_rows", rows: 2, importInstead: true,
		},
	} {
		e, fs := newScopeEnv(t)
		fs.err = tc.err
		rec := e.do(t, http.MethodPost, scopeBase, `{"type":"ip","value":"x","in_scope":true}`, withCookie(tokenPentester))
		switch {
		case tc.importInstead:
			rec = e.do(t, http.MethodPost, scopeBase+"/import", `{"csv":"x"}`, withCookie(tokenPentester))
		case tc.listInstead:
			rec = e.do(t, http.MethodGet, scopeBase, "", withCookie(tokenPentester))
		}
		var p struct {
			Code   string `json:"code"`
			Field  string `json:"field"`
			Reason string `json:"reason"`
			Rows   []struct {
				Row    int    `json:"row"`
				Field  string `json:"field"`
				Reason string `json:"reason"`
			} `json:"rows"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if rec.Code != tc.status || p.Code != tc.code || p.Field != tc.field || p.Reason != tc.reason || len(p.Rows) != tc.rows {
			t.Errorf("%s: %d %+v", name, rec.Code, p)
		}
		if tc.rows > 0 && (p.Rows[0].Row != 3 || p.Rows[1].Field != "in_scope") {
			t.Errorf("%s: rows %+v", name, p.Rows)
		}
	}
}
