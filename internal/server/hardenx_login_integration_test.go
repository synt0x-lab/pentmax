//go:build integration

package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"

	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// This file says for hardenx_integration_test.go how a user signs in and what must
// end a login. Below that are the faults that take the place of a defence there.
// They are mistakes that a real application can have.

const hardenxPassword = "a password only for this test"

func hashPassword(t *testing.T) sql.NullString {
	t.Helper()
	hash, err := auth.NewHasher().Hash(t.Context(), hardenxPassword)
	if err != nil {
		t.Fatal(err)
	}
	return sql.NullString{String: hash, Valid: true}
}

// signInAs is the login form, filled in by a user that addUser created.
func signInAs(user string) attack.Request {
	return attack.Request{
		Body:      attack.JSON(map[string]string{"email": user + "@example.test", "password": hardenxPassword}),
		AccountIn: "email", PasswordIn: "password",
	}
}

var changePassword = attack.Request{
	Body: attack.JSON(map[string]string{"current_password": hardenxPassword, "new_password": "seven wet horses ate a lamp"}),
}

// endings says what must end a login. What ends it for good is tried on new users.
func (h *hardenx) endings() []attack.Session {
	return []attack.Session{
		{
			Actor: "ada", Logout: signOut, EndOthers: endOthers, Disable: h.deactivate,
			NewUser: func(name string) (attack.Actor, error) {
				h.addUser(name, identity.RoleAdmin)
				return h.session(name, "admin"), nil
			},
			TakeRole: func(user string) error { return h.change(user, http.MethodPatch, "", `{"role":"pentester"}`) },
		},
		{ // The role of a client never changes.
			Actor: "carol", Logout: portalSignOut, EndOthers: portalEndOthers, Disable: h.deactivate,
			NewUser: func(name string) (attack.Actor, error) {
				h.addClient(name)
				return onPortal(h.session(name, "client")), nil
			},
		},
		{ // A token has no logout, and there is no page that only tokens may open.
			Actor: "pete (read token)", EndOthers: endOthers, Disable: h.deactivate,
			NewUser: func(name string) (attack.Actor, error) {
				h.addUser(name, identity.RolePentester)
				return h.tokenThenBrowser(name), nil
			},
		},
		// The form is only the first step of signing in.
		{Actor: "hana (before MFA)", SignIn: signIn},
		{Actor: "carol (before MFA)", SignIn: portalSignIn},
	}
}

// tokenThenBrowser is a user whose first login is an API token, and whose later ones
// are browsers. A token cannot change the password, but the change must end it.
func (h *hardenx) tokenThenBrowser(name string) attack.Actor {
	h.t.Helper()
	a := h.token(name, "read")
	next, browser := a.Login, h.session(name, "").Login
	a.Login = func() (attack.Auth, error) {
		login := next
		next = browser
		return login()
	}
	return a
}

func (h *hardenx) deactivate(user string) error {
	return h.change(user, http.MethodPost, "/deactivate", "")
}

// change is a request of an admin about the account of a user.
func (h *hardenx) change(user, method, path, body string) error {
	code, out := h.do(h.t, h.admin, method, "/api/internal/users/"+h.users[user].String()+path, "", []byte(body), "")
	if code != http.StatusOK {
		return fmt.Errorf("%s of a user = %d: %s", method+path, code, out)
	}
	return nil
}

// cachedSessions remembers whose session it is, and never asks the database again.
type cachedSessions struct {
	SessionAuthenticator
	seen sync.Map
}

func (c *cachedSessions) Authenticate(ctx context.Context, token string) (identity.Principal, error) {
	return cached(ctx, &c.seen, token, c.SessionAuthenticator.Authenticate)
}

// cachedTokens does the same with API tokens.
type cachedTokens struct {
	TokenAdmin
	seen sync.Map
}

func (c *cachedTokens) Authenticate(ctx context.Context, token string) (identity.Principal, error) {
	return cached(ctx, &c.seen, token, c.TokenAdmin.Authenticate)
}

func cached(ctx context.Context, seen *sync.Map, token string, ask func(context.Context, string) (identity.Principal, error)) (identity.Principal, error) {
	if p, ok := seen.Load(token); ok {
		return p.(identity.Principal), nil
	}
	p, err := ask(ctx, token)
	if err == nil {
		seen.Store(token, p)
	}
	return p, err
}

func isSignIn(r *http.Request) bool {
	route := r.Method + " " + r.URL.Path
	return route == signIn || route == portalSignIn
}

// keepSession is an application whose login goes on with the session ID that the
// browser sent, and gives it no new one.
func keepSession(s *stack, app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		old, sent := session.HashToken(session.TokenFromRequest(r))
		if !sent || !isSignIn(r) {
			app.ServeHTTP(w, r)
			return
		}
		answer := httptest.NewRecorder()
		app.ServeHTTP(answer, r)
		for _, c := range answer.Result().Cookies() {
			created, ok := session.HashToken(c.Value)
			if !ok || c.Name != session.CookieName {
				continue
			}
			_, err := s.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE token_hash = ?", old)
			if err == nil {
				_, err = s.db.ExecContext(r.Context(), "UPDATE sessions SET token_hash = ? WHERE token_hash = ?", old, created)
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			answer.Header().Del("Set-Cookie")
		}
		maps.Copy(w.Header(), answer.Header())
		w.WriteHeader(answer.Code)
		_, _ = answer.Body.WriteTo(w)
	})
}

// tellAccounts is an application whose login says that an account does not exist.
func tellAccounts(s *stack, app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isSignIn(r) {
			body, err := io.ReadAll(r.Body)
			var form struct{ Email string }
			if err == nil {
				err = json.Unmarshal(body, &form)
			}
			if err == nil {
				err = s.db.QueryRowContext(r.Context(), "SELECT email FROM users WHERE email = ?", form.Email).Scan(&form.Email)
			}
			if errors.Is(err, sql.ErrNoRows) {
				writeProblem(w, r, http.StatusUnauthorized, "There is no such account.")
				return
			} else if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		app.ServeHTTP(w, r)
	})
}
