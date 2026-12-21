package session

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNewToken(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	for range 100 {
		token, hash := newToken()
		if len(token) != 43 {
			t.Fatalf("token length %d, want 43", len(token))
		}
		if seen[token] {
			t.Fatal("duplicate token")
		}
		seen[token] = true
		sum := sha256.Sum256([]byte(token))
		if string(hash) != string(sum[:]) {
			t.Fatal("hash is not SHA-256 of the token")
		}
		if h, ok := hashToken(token); !ok || string(h) != string(hash) {
			t.Fatal("hashToken rejects or mis-hashes a valid token")
		}
	}
}

func TestHashTokenRejectsMalformed(t *testing.T) {
	t.Parallel()

	valid, _ := newToken()
	for name, token := range map[string]string{
		"empty":           "",
		"short":           valid[:42],
		"long":            valid + "A",
		"standard base64": "+" + valid[1:],
		"padding":         valid[:42] + "=",
		// The last of 43 characters carries 2 unused bits; 'B' (index 1)
		// sets one of them, so this is never a canonical encoding.
		"non-canonical": valid[:42] + "B",
		"spaces":        " " + valid[1:],
		"unicode":       "é" + valid[2:],
		"sql-ish":       strings.Repeat("'", 43),
		"control chars": strings.Repeat("\x00", 43),
	} {
		if _, ok := hashToken(token); ok {
			t.Errorf("%s: malformed token accepted", name)
		}
	}
}

func TestCookieAttributes(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	SetCookie(rec, "tok")
	set := rec.Header().Get("Set-Cookie")
	for _, want := range []string{"__Host-pentmax_session=tok", "Path=/", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(set, want) {
			t.Errorf("Set-Cookie %q lacks %s", set, want)
		}
	}
	if strings.Contains(set, "Domain") || strings.Contains(set, "Expires") || strings.Contains(set, "Max-Age") {
		t.Errorf("Set-Cookie %q must be a host-only session cookie", set)
	}

	rec = httptest.NewRecorder()
	ClearCookie(rec)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge >= 0 || cookies[0].Value != "" || !cookies[0].Secure {
		t.Errorf("ClearCookie = %+v", cookies)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	if TokenFromRequest(req) != "" {
		t.Error("token without cookie")
	}
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "abc"}) //nolint:gosec // G124: request cookie.
	if TokenFromRequest(req) != "abc" {
		t.Error("token not read from cookie")
	}
}

func TestTruncate(t *testing.T) {
	t.Parallel()

	if got := truncateUserAgent("short"); got != "short" {
		t.Errorf("truncate short = %q", got)
	}
	long := strings.Repeat("é", 200) // 400 bytes
	got := truncateUserAgent(long)
	if len(got) > maxUserAgent || !utf8.ValidString(got) {
		t.Errorf("truncate produced %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
	if got := truncateUserAgent("a\xffb"); !utf8.ValidString(got) {
		t.Error("invalid UTF-8 not replaced")
	}
}
