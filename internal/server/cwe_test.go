package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/cwe"
)

func TestListCWE(t *testing.T) {
	t.Parallel()
	e, _ := newLibraryEnv(t)
	const target = "/api/internal/cwe"
	if rec := e.do(t, http.MethodGet, target, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session = %d", rec.Code)
	}
	rec := e.do(t, http.MethodGet, target, "", withCookie(tokenPentester))
	var list struct {
		Version string `json:"version"`
		Items   []struct {
			ID       int      `json:"id"`
			Name     string   `json:"name"`
			Warnings []string `json:"warnings"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET = %d, %v", rec.Code, err)
	}
	if list.Version != cwe.Version() || len(list.Items) != len(cwe.All()) {
		t.Errorf("version %q, %d items", list.Version, len(list.Items))
	}
	if !strings.Contains(rec.Body.String(), `"XSS"`) {
		t.Error("CWE-79 has no term XSS")
	}
	if strings.Contains(rec.Body.String(), `"warnings":null`) {
		t.Error("warnings must be an array")
	}
}
