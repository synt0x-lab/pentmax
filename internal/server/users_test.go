package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
)

// Tokens of the user-administration tests (43 base64url characters).
const (
	tokenAdminFresh   = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
	tokenAdminStale   = "SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS"
	tokenAdminPartial = "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP"
	tokenPentester    = "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
	tokenClientPart   = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
)

var usersNow = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

// Target IDs that make the fake return specific errors.
var (
	targetOK       = mustID("01900000-0000-7000-8000-000000000001")
	targetSelf     = mustID("01900000-0000-7000-8000-000000000002")
	targetLast     = mustID("01900000-0000-7000-8000-000000000003")
	targetMissing  = mustID("01900000-0000-7000-8000-000000000004")
	targetConflict = mustID("01900000-0000-7000-8000-000000000005")
	targetSurface  = mustID("01900000-0000-7000-8000-000000000006")
)

func mustID(s string) id.ID {
	var v id.ID
	if err := v.UnmarshalText([]byte(s)); err != nil {
		panic(err)
	}
	return v
}

type fakeUsers struct {
	mu    sync.Mutex
	calls []string // "op target actor temporary"
}

func (f *fakeUsers) note(op string, uid id.ID, a useradmin.Actor, extra string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.TrimSpace(op+" "+uid.String()+" "+a.UserID.String()+" "+a.Source+" "+extra))
}

func (f *fakeUsers) result(uid id.ID) (useradmin.User, error) {
	switch uid {
	case targetSelf:
		return useradmin.User{}, useradmin.ErrSelf
	case targetLast:
		return useradmin.User{}, useradmin.ErrLastAdmin
	case targetMissing:
		return useradmin.User{}, useradmin.ErrNotFound
	case targetConflict:
		return useradmin.User{}, useradmin.ErrConflict
	case targetSurface:
		return useradmin.User{}, useradmin.ErrSurfaceChange
	}
	locked := usersNow.Add(time.Minute)
	return useradmin.User{
		ID: uid, Email: "u@example.test", DisplayName: "U", Role: identity.RolePentester,
		HasPassword: true, FailedLogins: 5, LockedUntil: &locked, CreatedAt: usersNow,
	}, nil
}

func (f *fakeUsers) List(context.Context) ([]useradmin.User, error) {
	u, _ := f.result(targetOK)
	return []useradmin.User{u}, nil
}

func (f *fakeUsers) Get(_ context.Context, uid id.ID) (useradmin.User, error) { return f.result(uid) }

func (f *fakeUsers) Create(_ context.Context, a useradmin.Actor, u useradmin.NewUser) (useradmin.User, error) {
	f.note("create", id.ID{}, a, u.Email+" temporary="+boolStr(u.Temporary))
	switch u.Email {
	case "taken@example.test":
		return useradmin.User{}, auth.ErrEmailTaken
	case "weak@example.test":
		return useradmin.User{}, &auth.PolicyError{Violations: []string{auth.ViolationCommon, auth.ViolationTooShort}}
	}
	return f.result(targetOK)
}

func (f *fakeUsers) Update(_ context.Context, a useradmin.Actor, uid id.ID, u useradmin.Update) (useradmin.User, error) {
	f.note("update", uid, a, "role="+boolStr(u.Role != nil))
	return f.result(uid)
}

func (f *fakeUsers) Deactivate(_ context.Context, a useradmin.Actor, uid id.ID) (useradmin.User, error) {
	f.note("deactivate", uid, a, "")
	return f.result(uid)
}

func (f *fakeUsers) Reactivate(_ context.Context, a useradmin.Actor, uid id.ID) (useradmin.User, error) {
	f.note("reactivate", uid, a, "")
	return f.result(uid)
}

func (f *fakeUsers) SetPassword(_ context.Context, a useradmin.Actor, uid id.ID, _ string, temporary bool) (useradmin.User, error) {
	f.note("password", uid, a, "temporary="+boolStr(temporary))
	return f.result(uid)
}

func (f *fakeUsers) Unlock(_ context.Context, a useradmin.Actor, uid id.ID) (useradmin.User, error) {
	f.note("unlock", uid, a, "")
	return f.result(uid)
}

func (f *fakeUsers) ResetMFA(_ context.Context, a useradmin.Actor, uid id.ID) (useradmin.User, error) {
	f.note("mfa-reset", uid, a, "")
	return f.result(uid)
}

func (f *fakeUsers) Remove(_ context.Context, a useradmin.Actor, uid id.ID, confirm string) (useradmin.User, error) {
	f.note("remove", uid, a, confirm)
	switch confirm {
	case "active@example.test":
		return useradmin.User{}, useradmin.ErrActive
	case "owner@example.test":
		return useradmin.User{}, useradmin.ErrOwnsEngagements
	case "portal@example.test":
		return useradmin.User{}, useradmin.ErrPortalAccount
	case "removed@example.test":
		return useradmin.User{}, useradmin.ErrRemoved
	case "wrong@example.test":
		return useradmin.User{}, useradmin.ErrConfirmation
	}
	u, err := f.result(uid)
	removed := usersNow
	u.RemovedAt = &removed
	return u, err
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

type usersEnv struct {
	*authEnv
	users *fakeUsers
}

func newUsersEnv(t *testing.T) *usersEnv {
	t.Helper()
	fake := newFakeAuth()
	admin := func(state identity.SessionState, at time.Time) identity.Principal {
		p := identity.Principal{
			UserID: testUserID, Email: "admin@example.test", DisplayName: "Ada", Role: identity.RoleAdmin,
			State: state, AuthenticatedAt: at, PasswordChangeRequired: state == identity.StatePartial, HasMFA: true,
		}
		if state == identity.StatePartial {
			p.PendingStep = identity.StepPasswordChange
		}
		return p
	}
	fake.sessions[tokenAdminFresh] = admin(identity.StateFull, usersNow.Add(-ReauthWindow+time.Second))
	fake.sessions[tokenAdminStale] = admin(identity.StateFull, usersNow.Add(-ReauthWindow))
	fake.sessions[tokenAdminPartial] = admin(identity.StatePartial, usersNow)
	fake.sessions[tokenPentester] = identity.Principal{
		UserID: testUserID, Email: "pete@example.test", Role: identity.RolePentester,
		State: identity.StateFull, AuthenticatedAt: usersNow,
	}
	fake.sessions[tokenClientPart] = identity.Principal{
		UserID: testUserID, Email: "client@example.test", Role: identity.RoleClient,
		State: identity.StatePartial, AuthenticatedAt: usersNow, PasswordChangeRequired: true,
		PendingStep: identity.StepPasswordChange, HasMFA: true,
	}
	users := &fakeUsers{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Users: users, SPA: testSPA(),
		Now: func() time.Time { return usersNow },
	})
	return &usersEnv{authEnv: &authEnv{h: s.Handler(), fake: fake, srv: s}, users: users}
}

type problemBody struct {
	Status     int      `json:"status"`
	Code       string   `json:"code"`
	Violations []string `json:"violations"`
	Detail     string   `json:"detail"`
}

func readProblem(t *testing.T, body string) problemBody {
	t.Helper()
	var p problemBody
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatalf("not a problem body: %v\n%s", err, body)
	}
	return p
}

func TestUserAdminRequiresAdmin(t *testing.T) {
	t.Parallel()

	e := newUsersEnv(t)
	for name, tc := range map[string]struct {
		opts []reqOpt
		want int
	}{
		"anonymous":     {nil, http.StatusUnauthorized},
		"pentester":     {[]reqOpt{withCookie(tokenPentester)}, http.StatusNotFound},
		"client":        {[]reqOpt{withCookie(tokenClient)}, http.StatusNotFound},
		"partial admin": {[]reqOpt{withCookie(tokenAdminPartial)}, http.StatusUnauthorized},
		"admin":         {[]reqOpt{withCookie(tokenAdminStale)}, http.StatusOK},
	} {
		for _, target := range []string{"/api/internal/users", "/api/internal/users/" + targetOK.String()} {
			if rec := e.do(t, http.MethodGet, target, "", tc.opts...); rec.Code != tc.want {
				t.Errorf("%s GET %s = %d, want %d", name, target, rec.Code, tc.want)
			}
		}
	}
	if len(e.users.calls) != 0 {
		t.Errorf("reads must not call mutating operations: %v", e.users.calls)
	}
}

func TestUserListShowsLockout(t *testing.T) {
	t.Parallel()

	e := newUsersEnv(t)
	rec := e.do(t, http.MethodGet, "/api/internal/users", "", withCookie(tokenAdminStale))
	var body struct {
		Users []map[string]any `json:"users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Users) != 1 {
		t.Fatalf("list = %s (%v)", rec.Body, err)
	}
	u := body.Users[0]
	if u["locked_until"] == nil || u["failed_logins"] != float64(5) || u["active"] != true {
		t.Errorf("user = %v", u)
	}
	if strings.Contains(rec.Body.String(), "hash") {
		t.Error("user list mentions a hash")
	}
}

func TestSensitiveUserChangesRequireReauthentication(t *testing.T) {
	t.Parallel()

	target := "/api/internal/users/" + targetOK.String()
	cases := []struct {
		method, path, body string
		sensitive          bool
	}{
		{http.MethodPost, "/api/internal/users", `{"email":"n@example.test","display_name":"N","role":"pentester","password":"x"}`, true},
		{http.MethodPatch, target, `{"role":"admin"}`, true},
		{http.MethodPatch, target, `{"display_name":"New name"}`, false},
		{http.MethodPost, target + "/deactivate", "", true},
		{http.MethodPost, target + "/reactivate", "", true},
		{http.MethodPut, target + "/password", `{"password":"x"}`, true},
		{http.MethodPost, target + "/unlock", "", false},
		{http.MethodDelete, target + "/mfa", "", true},
		{http.MethodPost, target + "/remove", `{"confirm_email":"u@example.test"}`, true},
	}
	for _, c := range cases {
		e := newUsersEnv(t)
		rec := e.do(t, c.method, c.path, c.body, withCookie(tokenAdminStale))
		if c.sensitive {
			if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusForbidden || p.Code != codeReauthRequired {
				t.Errorf("%s %s (stale) = %d %+v, want 403 %s", c.method, c.path, rec.Code, p, codeReauthRequired)
			}
			if len(e.users.calls) != 0 {
				t.Errorf("%s %s reached the service without re-authentication", c.method, c.path)
			}
		} else if rec.Code >= 300 {
			t.Errorf("%s %s (stale) = %d, want success: %s", c.method, c.path, rec.Code, rec.Body)
		}

		rec = e.do(t, c.method, c.path, c.body, withCookie(tokenAdminFresh))
		if rec.Code >= 300 {
			t.Errorf("%s %s (fresh) = %d: %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
}

func TestUserAdminPassesActorAndTemporaryPassword(t *testing.T) {
	t.Parallel()

	e := newUsersEnv(t)
	e.do(t, http.MethodPost, "/api/internal/users",
		`{"email":"n@example.test","display_name":"N","role":"pentester","password":"x"}`, withCookie(tokenAdminFresh))
	e.do(t, http.MethodPut, "/api/internal/users/"+targetOK.String()+"/password", `{"password":"x"}`, withCookie(tokenAdminFresh))
	want := []string{
		"create " + id.ID{}.String() + " " + testUserID.String() + " http n@example.test temporary=true",
		"password " + targetOK.String() + " " + testUserID.String() + " http temporary=true",
	}
	if strings.Join(e.users.calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls =\n%s\nwant\n%s", strings.Join(e.users.calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestUserAdminErrors(t *testing.T) {
	t.Parallel()

	e := newUsersEnv(t)
	cases := []struct {
		name, method, path, body string
		status                   int
		code                     string
	}{
		{"self", http.MethodPost, "/api/internal/users/" + targetSelf.String() + "/deactivate", "", http.StatusForbidden, codeSelf},
		{"last admin", http.MethodPatch, "/api/internal/users/" + targetLast.String(), `{"role":"pentester"}`, http.StatusConflict, codeLastAdmin},
		{"conflict", http.MethodPatch, "/api/internal/users/" + targetConflict.String(), `{"role":"pentester"}`, http.StatusConflict, codeConflict},
		{"missing", http.MethodPost, "/api/internal/users/" + targetMissing.String() + "/unlock", "", http.StatusNotFound, ""},
		{"email taken", http.MethodPost, "/api/internal/users", `{"email":"taken@example.test","display_name":"T","role":"admin","password":"x"}`, http.StatusConflict, codeEmailTaken},
		{"bad id", http.MethodGet, "/api/internal/users/not-a-uuid", "", http.StatusBadRequest, ""},
		{"bad role", http.MethodPost, "/api/internal/users", `{"email":"r@example.test","display_name":"R","role":"root","password":"x"}`, http.StatusBadRequest, ""},
		// Portal accounts come from client contacts.
		{"client role on create", http.MethodPost, "/api/internal/users", `{"email":"c@example.test","display_name":"C","role":"client","password":"x"}`, http.StatusBadRequest, ""},
		{"client role on update", http.MethodPatch, "/api/internal/users/" + targetOK.String(), `{"role":"client"}`, http.StatusBadRequest, ""},
		{"surface change", http.MethodPatch, "/api/internal/users/" + targetSurface.String(), `{"role":"admin"}`, http.StatusConflict, codeSurfaceChange},
		{"unknown field", http.MethodPatch, "/api/internal/users/" + targetOK.String(), `{"display_name":"x","deactivated_at":null}`, http.StatusBadRequest, ""},
		{"empty patch", http.MethodPatch, "/api/internal/users/" + targetOK.String(), `{}`, http.StatusBadRequest, ""},
		// Account removal.
		{"remove active", http.MethodPost, "/api/internal/users/" + targetOK.String() + "/remove", `{"confirm_email":"active@example.test"}`, http.StatusConflict, codeAccountActive},
		{"remove owner", http.MethodPost, "/api/internal/users/" + targetOK.String() + "/remove", `{"confirm_email":"owner@example.test"}`, http.StatusConflict, codeOwnsEngagements},
		{"remove portal", http.MethodPost, "/api/internal/users/" + targetOK.String() + "/remove", `{"confirm_email":"portal@example.test"}`, http.StatusConflict, codePortalAccount},
		{"removed", http.MethodPost, "/api/internal/users/" + targetOK.String() + "/remove", `{"confirm_email":"removed@example.test"}`, http.StatusConflict, codeAccountRemoved},
		{"wrong confirmation", http.MethodPost, "/api/internal/users/" + targetOK.String() + "/remove", `{"confirm_email":"wrong@example.test"}`, http.StatusBadRequest, codeInvalidField},
		{"no confirmation", http.MethodPost, "/api/internal/users/" + targetOK.String() + "/remove", `{}`, http.StatusBadRequest, ""},
		{"remove self", http.MethodPost, "/api/internal/users/" + targetSelf.String() + "/remove", `{"confirm_email":"admin@example.test"}`, http.StatusForbidden, codeSelf},
		{"long name", http.MethodPatch, "/api/internal/users/" + targetOK.String(), `{"display_name":"` + strings.Repeat("n", 201) + `"}`, http.StatusBadRequest, ""},
	}
	for _, c := range cases {
		rec := e.do(t, c.method, c.path, c.body, withCookie(tokenAdminFresh))
		p := readProblem(t, rec.Body.String())
		if rec.Code != c.status || p.Code != c.code {
			t.Errorf("%s: %d %q, want %d %q (%s)", c.name, rec.Code, p.Code, c.status, c.code, rec.Body)
		}
	}

	rec := e.do(t, http.MethodPost, "/api/internal/users",
		`{"email":"weak@example.test","display_name":"W","role":"admin","password":"x"}`, withCookie(tokenAdminFresh))
	p := readProblem(t, rec.Body.String())
	if rec.Code != http.StatusBadRequest || p.Code != codePasswordPolicy || strings.Join(p.Violations, ",") != "common,too_short" {
		t.Errorf("policy violation = %d %+v", rec.Code, p)
	}
}

func TestReauthenticate(t *testing.T) {
	t.Parallel()

	e := newUsersEnv(t)
	path := "/api/internal/session/reauthenticate"
	for _, c := range []struct {
		name, body string
		token      string
		status     int
		code       string
	}{
		{"wrong", reauthBody("nope", totpProof(fakeCode)), tokenAdminStale, http.StatusForbidden, codeInvalidPassword},
		{"locked", reauthBody(fakeLocked, totpProof(fakeCode)), tokenAdminStale, http.StatusTooManyRequests, codeAccountLocked},
		{"wrong factor", reauthBody(fakeRight, totpProof("000000")), tokenAdminStale, http.StatusForbidden, codeInvalidSecondFactor},
		// The password alone is not enough.
		{"no factor", `{"password":"` + fakeRight + `"}`, tokenAdminStale, http.StatusBadRequest, ""},
		{"recovery code", reauthBody(fakeRight, `{"method":"recovery_code","code":"AAAA-BBBB-CCCC-DDDD"}`), tokenAdminStale, http.StatusBadRequest, ""},
		{"code and credential", reauthBody(fakeRight, `{"method":"totp","code":"123456","credential":{}}`), tokenAdminStale, http.StatusBadRequest, ""},
		{"unknown method", reauthBody(fakeRight, `{"method":"sms","code":"123456"}`), tokenAdminStale, http.StatusBadRequest, ""},
		{"partial session", reauthBody(fakeRight, totpProof(fakeCode)), tokenAdminPartial, http.StatusUnauthorized, ""},
		{"anonymous", reauthBody(fakeRight, totpProof(fakeCode)), "", http.StatusUnauthorized, ""},
		{"right", reauthBody(fakeRight, totpProof(fakeCode)), tokenAdminStale, http.StatusNoContent, ""},
	} {
		var opts []reqOpt
		if c.token != "" {
			opts = append(opts, withCookie(c.token))
		}
		rec := e.do(t, http.MethodPost, path, c.body, opts...)
		code := ""
		if rec.Body.Len() > 0 {
			code = readProblem(t, rec.Body.String()).Code
		}
		if rec.Code != c.status || code != c.code {
			t.Errorf("%s: %d %q, want %d %q", c.name, rec.Code, code, c.status, c.code)
		}
	}
	// After the confirmation the stale session may perform sensitive changes.
	if rec := e.do(t, http.MethodPost, "/api/internal/users/"+targetOK.String()+"/deactivate", "", withCookie(tokenAdminStale)); rec.Code != http.StatusOK {
		t.Errorf("deactivate after re-authentication = %d: %s", rec.Code, rec.Body)
	}
}

func TestChangeOwnPassword(t *testing.T) {
	t.Parallel()

	e := newUsersEnv(t)
	body := func(current, next string) string {
		return `{"current_password":"` + current + `","new_password":"` + next + `"}`
	}
	for _, c := range []struct {
		name, path, body, token string
		status                  int
		code                    string
	}{
		{"wrong current", "/api/internal/session/password", body("nope", "a new password"), tokenAdminStale, http.StatusForbidden, codeInvalidPassword},
		{"locked", "/api/internal/session/password", body(fakeLocked, "a new password"), tokenAdminStale, http.StatusTooManyRequests, codeAccountLocked},
		{"policy", "/api/internal/session/password", body(fakeRight, fakeWeak), tokenAdminStale, http.StatusBadRequest, codePasswordPolicy},
		{"same", "/api/internal/session/password", body(fakeRight, fakeRight), tokenAdminStale, http.StatusBadRequest, codeSamePassword},
		{"anonymous", "/api/internal/session/password", body(fakeRight, "a new password"), "", http.StatusUnauthorized, ""},
		{"client on internal", "/api/internal/session/password", body(fakeRight, "a new password"), tokenClientPart, http.StatusNotFound, ""},
	} {
		var opts []reqOpt
		if c.token != "" {
			opts = append(opts, withCookie(c.token))
		}
		rec := e.do(t, http.MethodPut, c.path, c.body, opts...)
		p := readProblem(t, rec.Body.String())
		if rec.Code != c.status || p.Code != c.code {
			t.Errorf("%s: %d %q, want %d %q (%s)", c.name, rec.Code, p.Code, c.status, c.code, rec.Body)
		}
	}

	// A partial session at the password change may change the password and
	// gets a new session.
	for path, token := range map[string]string{
		"/api/internal/session/password": tokenAdminPartial,
		"/api/portal/session/password":   tokenClientPart,
	} {
		rec := e.do(t, http.MethodPut, path, body(fakeRight, "a new password"), withCookie(token))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		if c := sessionCookie(t, rec); c == nil || c.Value != tokenNew {
			t.Errorf("%s: new session cookie not set", path)
		}
		var s struct {
			State                  string `json:"state"`
			PasswordChangeRequired bool   `json:"password_change_required"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &s)
		if s.State != "full" || s.PasswordChangeRequired {
			t.Errorf("%s: session after change = %+v", path, s)
		}
	}
}

func TestPartialSessionIsConfined(t *testing.T) {
	t.Parallel()

	e := newUsersEnv(t)
	rec := e.do(t, http.MethodGet, "/api/internal/session", "", withCookie(tokenAdminPartial))
	var s struct {
		State                  string `json:"state"`
		PasswordChangeRequired bool   `json:"password_change_required"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || rec.Code != http.StatusOK || s.State != "partial" || !s.PasswordChangeRequired {
		t.Errorf("GET session (partial) = %d %s", rec.Code, rec.Body)
	}
	for _, path := range []string{"/api/internal/users", "/api/internal/anything"} {
		if rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdminPartial)); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s with a partial session = %d, want 401", path, rec.Code)
		}
	}
	if rec := e.do(t, http.MethodGet, "/api/portal/session", "", withCookie(tokenClientPart)); rec.Code != http.StatusOK {
		t.Errorf("portal GET session (partial) = %d", rec.Code)
	}
}

func totpProof(code string) string { return `{"method":"totp","code":"` + code + `"}` }

func reauthBody(password, proof string) string {
	return `{"password":"` + password + `","mfa":` + proof + `}`
}
