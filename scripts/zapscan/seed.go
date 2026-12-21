//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// seeder creates objects through the internal API as the scan admin, so
// that the active scans reach handlers with real IDs instead of a 404 for
// every literal "{id}".
type seeder struct {
	ctx   context.Context
	base  string // http://127.0.0.1:PORT/api/internal
	token string
	log   []string
}

// seeded are the IDs per path parameter. Keys with a path prefix
// ("/clients/{id}") win over plain parameter names.
type seeded map[string]string

func (s *seeder) do(method, path string, body any, header map[string]string) (http.Header, map[string]any) {
	var r io.Reader
	contentType := "application/json"
	switch b := body.(type) {
	case nil:
	case []byte:
		r, contentType = bytes.NewReader(b), "application/octet-stream"
	default:
		j, _ := json.Marshal(b)
		r = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(s.ctx, method, s.base+path, r)
	if err != nil {
		s.log = append(s.log, fmt.Sprintf("%s %s: %v", method, path, err))
		return nil, nil
	}
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	req.AddCookie(&http.Cookie{Name: cookieName, Value: s.token}) //nolint:gosec // G124: a request cookie; the attributes belong to Set-Cookie.
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.log = append(s.log, fmt.Sprintf("%s %s: %v", method, path, err))
		return nil, nil
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode >= 300 {
		s.log = append(s.log, fmt.Sprintf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw))))
	}
	return resp.Header, out
}

// create posts body and returns the "id" of the answer.
func (s *seeder) create(path string, body any) string {
	_, out := s.do(http.MethodPost, path, body, nil)
	v, _ := out["id"].(string)
	return v
}

// items returns the "items" array of an answer.
func items(out map[string]any) []map[string]any {
	list, _ := out["items"].([]any)
	var res []map[string]any
	for _, v := range list {
		if m, ok := v.(map[string]any); ok {
			res = append(res, m)
		}
	}
	return res
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func seed(ctx context.Context, base, token, clientID string) (seeded, []string) {
	s := &seeder{ctx: ctx, base: base + "/api/internal", token: token}
	ids := seeded{"locale": "en", "/clients/{id}": clientID}

	_, users := s.do(http.MethodGet, "/users", nil, nil)
	pentester := ""
	for _, u := range items(map[string]any{"items": users["users"]}) {
		if str(u, "email") == "zap.pentester@example.test" {
			pentester = str(u, "id")
		}
	}
	ids["/users/{id}"], ids["userId"] = pentester, pentester
	ids["contactId"] = s.create("/clients/"+clientID+"/contacts", map[string]any{"name": "Scan Contact", "email": "scan.contact@example.test"})

	eid := s.create("/engagements", map[string]any{"client_id": clientID, "name": "Scan engagement", "owner_id": pentester})
	ids["/engagements/{id}"], ids["engagementId"] = eid, eid
	e := "/engagements/" + eid
	// Out of draft: the portal sees it, and it cannot be deleted.
	if h, _ := s.do(http.MethodGet, e, nil, nil); h != nil {
		s.do(http.MethodPost, e+"/transitions", map[string]any{"to": "scoping"}, map[string]string{"If-Match": h.Get("ETag")})
	}
	ids["itemId"] = s.create(e+"/scope", map[string]any{"type": "ip", "value": "10.0.0.1", "in_scope": true})
	now := time.Now().UTC()
	ids["windowId"] = s.create(e+"/testing-windows", map[string]any{
		"starts_at": now.Add(24 * time.Hour).Format(time.RFC3339), "ends_at": now.Add(48 * time.Hour).Format(time.RFC3339),
	})
	ids["authorizationId"] = s.create(e+"/authorizations", map[string]any{
		"type": "email", "granted_by": "Scan Client CISO", "granted_at": now.Add(-time.Hour).Format(time.RFC3339),
	})
	ids["/engagements/{id}/emergency-contacts/{contactId}"] = s.create(e+"/emergency-contacts", map[string]any{"name": "Scan On-call", "phone": "+3612345678"})
	fid := s.create(e+"/findings", map[string]any{"title": "Scan finding", "severity": "medium", "description": "Seed **text**."})
	ids["findingId"] = fid
	ids["commentId"] = s.create(e+"/findings/"+fid+"/comments", map[string]any{"body": "Seed comment."})
	ids["fileId"] = s.create(e+"/files?filename="+url.QueryEscape("seed.txt"), []byte("seed file"))
	ids["evidenceId"] = s.create(e+"/findings/"+fid+"/evidence?filename="+url.QueryEscape("seed.txt"), []byte("seed evidence"))
	ids["entryId"] = s.create(e+"/vault", map[string]any{"kind": "password", "label": "Seed login", "username": "scan", "secret": "seed-secret-value"})

	lib := s.create("/library/templates", map[string]any{"title": "Seed template", "severity": "low"})
	ids["/library/templates/{templateId}"] = lib
	ct := s.create("/checklist-templates", map[string]any{
		"name": "Seed checklist", "sections": []any{map[string]any{"title": "Section", "items": []any{map[string]any{"title": "Item"}}}},
	})
	ids["/checklist-templates/{templateId}"] = ct
	_, cl := s.do(http.MethodPost, e+"/checklists", map[string]any{"template_id": ct}, nil)
	ids["checklistId"] = str(cl, "id")
	for _, it := range items(cl) {
		ids["/engagements/{id}/checklists/{checklistId}/items/{itemId}"] = str(it, "id")
	}
	_, tok := s.do(http.MethodPost, "/session/tokens", map[string]any{"name": "Seed token", "scope": "read", "expires_in_days": 7}, nil)
	if tm, ok := tok["token"].(map[string]any); ok {
		ids["tokenId"] = str(tm, "id")
	}

	_, rts := s.do(http.MethodGet, "/report-templates", nil, nil)
	if list := items(rts); len(list) > 0 {
		ids["/report-templates/{templateId}"] = str(list[0], "id")
		if vs, ok := list[0]["versions"].([]any); ok && len(vs) > 0 {
			if v, ok := vs[0].(map[string]any); ok {
				ids["versionId"] = str(v, "id")
			}
		}
	}
	for k, v := range ids {
		if v == "" {
			delete(ids, k)
		}
	}
	return ids, s.log
}

// substitute replaces the path parameters of an OpenAPI path with seeded
// IDs: the longest matching prefix rule first, then the parameter name.
func (ids seeded) substitute(path string) string {
	out := path
	for {
		i := strings.Index(out, "{")
		if i < 0 {
			return out
		}
		j := strings.Index(out[i:], "}")
		if j < 0 {
			return out
		}
		name := out[i+1 : i+j]
		prefix := path[:strings.Index(path, "{"+name+"}")+len(name)+2]
		v, best := "", -1
		for k, id := range ids {
			if strings.HasPrefix(k, "/") && strings.HasPrefix(prefix, k[:strings.LastIndex(k, "{")]) && strings.HasSuffix(k, "{"+name+"}") && len(k) > best {
				v, best = id, len(k)
			}
		}
		if v == "" {
			v = ids[name]
		}
		if v == "" {
			// Left for ZAP: such routes answer 404 and are noted as unseeded.
			v = "00000000-0000-7000-8000-000000000000"
		}
		out = out[:i] + v + out[i+j+1:]
	}
}
