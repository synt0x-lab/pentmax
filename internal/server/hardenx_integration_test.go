//go:build integration

package server

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"

	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// The routes under attack.
const (
	getEngagement = "GET /api/internal/engagements/{id}"
	postFile      = "POST /api/internal/engagements/{id}/files"
	getFile       = "GET /api/internal/engagements/{id}/files/{fileId}/content"
	deleteFile    = "DELETE /api/internal/engagements/{id}/files/{fileId}"
	getFinding    = "GET /api/internal/engagements/{id}/findings/{findingId}"
	putFinding    = "PUT /api/internal/engagements/{id}/findings/{findingId}"
	deleteFinding = "DELETE /api/internal/engagements/{id}/findings/{findingId}"
	getUsers      = "GET /api/internal/users"
	patchUser     = "PATCH /api/internal/users/{id}"
	getVisible    = "GET /api/portal/engagements/{engagementId}"
	getVault      = "GET /api/portal/engagements/{engagementId}/vault"
	putEntry      = "PUT /api/portal/engagements/{engagementId}/vault/{entryId}"
	deleteEntry   = "DELETE /api/portal/engagements/{engagementId}/vault/{entryId}"
	getRetention  = "GET /api/internal/system/retention"
)

// The routes of the login. Only the attacks in Spec.Sessions and those with
// Request.AccountIn use them.
const (
	signIn           = "POST /api/internal/session"
	getSession       = "GET /api/internal/session"
	signOut          = "DELETE /api/internal/session"
	endOthers        = "PUT /api/internal/session/password"
	portalSignIn     = "POST /api/portal/session"
	getPortalSession = "GET /api/portal/session"
	portalSignOut    = "DELETE /api/portal/session"
	portalEndOthers  = "PUT /api/portal/session/password"
	listEngagements  = "GET /api/internal/engagements" // shows whether an API token works
)

// proofs says which defence holds which routes. Without the defence, an attack must
// succeed on each of them, and it must reach the weakened queries in Runs.
var proofs = []attack.Proof{
	{Defence: "assignment-scope", Routes: []string{getEngagement}, Runs: []string{"GetEngagement"}},
	{Defence: "assignment-scope", Routes: []string{postFile, deleteFile, deleteFinding}, Runs: []string{"LockEngagement"}},
	{Defence: "assignment-scope", Routes: []string{getFile}, Runs: []string{"GetAttachment"}},
	{Defence: "assignment-scope", Routes: []string{getFinding}, Runs: []string{"GetFinding"}},
	{Defence: "assignment-scope", Routes: []string{putFinding}, Runs: []string{"LockEngagement", "GetFinding"}},

	{Defence: "finding-in-engagement", Routes: []string{deleteFinding}, Runs: []string{"LockFinding", "DeleteFinding"}},

	{Defence: "client-scope", Routes: []string{getVisible}, Runs: []string{"PortalGetEngagement"}},
	// Either query alone still holds: the first one looks for the engagement.
	{Defence: "client-scope", Routes: []string{getVault}, Runs: []string{"PortalGetEngagement", "PortalListVaultEntries"}},
	{Defence: "client-scope", Routes: []string{putEntry, deleteEntry}, Runs: []string{"PortalLockVaultEntry"}},

	{Defence: "admin-only", Routes: []string{getUsers, patchUser, getRetention}},
	{Defence: "mfa-step", Routes: []string{getUsers, patchUser, getRetention}},
	{Defence: "token-scope", Routes: []string{putFinding}},

	{Defence: "fresh-session", Routes: []string{
		signOut, endOthers, getSession, getRetention, portalSignOut, portalEndOthers, getPortalSession,
	}},
	{Defence: "fresh-token", Routes: []string{listEngagements, endOthers}},
	{Defence: "new-session", Routes: []string{signIn, portalSignIn}},
	{Defence: "same-answer", Routes: []string{signIn, portalSignIn}},
}

// TestHardenx attacks the complete application, and then each route again without
// each defence that holds it.
func TestHardenx(t *testing.T) {
	attack.ProveRoutes(t, hardenxSpec, proofs...)
}

// TestHardenxTimeLimits takes the time limits of the server out. It is a test of its
// own because ProveRoutes attacks single routes, and the slow clients attack the
// server.
func TestHardenxTimeLimits(t *testing.T) {
	attack.Prove(t, hardenxSpec, "time-limits")
}

// hardenxSpec describes the application to gohardenx. The parameter off is empty or
// a key of defences.
func hardenxSpec(t *testing.T, off string) attack.Spec {
	t.Helper()
	var w weakened
	if off != "" {
		d, ok := defences[off]
		if !ok {
			t.Fatalf("unknown defence %q", off)
		}
		var err error
		if w, err = weaken(d, storeQueries(t)); err != nil {
			t.Fatalf("%s: %v", off, err)
		}
	}
	trace := &attack.Trace{}
	s, server := newWeakStack(t, w, trace)
	h := &hardenx{stack: s, t: t, password: hashPassword(t), users: map[string]id.ID{}, clients: map[string]id.ID{}}
	h.users["ada"], h.users["pete"], h.users["paul"] = h.adminID, h.peteID, h.paul
	h.addUser("hana", identity.RoleAdmin)
	h.addClient("carol")
	h.addClient("dave")
	if err := checkOptions(h.opts, notSet); err != nil {
		t.Error(err)
	}
	var routes []string
	for _, r := range h.srv.Routes() {
		routes = append(routes, r.Pattern)
	}

	// staff lets admins in, and the owner with one of the logins. The owner of an
	// engagement is assigned to it.
	staff := func(kind string, logins ...string) access.Rule {
		return access.AnyOf(access.Owner(kind).WithRole(logins...), access.Roles("admin"))
	}
	rules := access.Rules{
		getEngagement: staff("engagement", "pentester", "read token", "write token"),
		postFile:      staff("file", "pentester"),
		getFile:       staff("file", "pentester"),
		deleteFile:    staff("file", "pentester"),
		getFinding:    staff("finding", "pentester", "read token", "write token"),
		putFinding:    staff("finding", "pentester", "write token"),
		deleteFinding: staff("finding", "pentester"),
		getUsers:      access.Roles("admin").On("user"),
		patchUser:     access.Roles("admin").On("user"),
		getVisible:    access.Owner("visible").WithRole("client"),
		getVault:      access.Owner("entry").WithRole("client"),
		putEntry:      access.Owner("entry").WithRole("client"),
		deleteEntry:   access.Owner("entry").WithRole("client"),
		getRetention:  access.Roles("admin"),
	}
	ifMatch := map[string]string{"If-Match": `"{version}"`}
	staffOwners, clientOwners := []string{"pete", "paul"}, []string{"carol", "dave"}
	return attack.Spec{
		Target:     attack.Server(server),
		Routes:     routes,
		LoginCheck: getSession,
		Actors: []attack.Actor{
			h.session("ada", "admin"), h.session("pete", "pentester"), h.session("paul", "pentester"),
			h.token("pete", "read"), h.token("pete", "write"),
			h.beforeMFA("pete"), h.beforeMFA("hana"),
			onPortal(h.session("carol", "client")), onPortal(h.session("dave", "client")), onPortal(h.beforeMFA("carol")),
		},
		Rules:    rules,
		LeftOut:  leftOut,
		Trace:    trace,
		Sessions: h.endings(),
		Requests: map[string]attack.Request{
			postFile: {
				Query: map[string]string{"filename": "new.txt"},
				Body:  attack.Body{ContentType: "application/octet-stream", Data: attack.Marker},
			},
			putFinding:    {Header: ifMatch, Body: attack.JSON(map[string]string{"title": attack.Marker, "severity": "low"})},
			deleteFinding: {Header: ifMatch},
			patchUser:     {Body: attack.JSON(map[string]string{"display_name": attack.Marker})},
			putEntry:      {Header: ifMatch, Body: attack.JSON(map[string]string{"label": attack.Marker, "kind": "password"})},
			deleteEntry:   {Header: ifMatch},
			getRetention:  {Shows: `"evidence_days":`},

			signIn: signInAs("hana"), portalSignIn: signInAs("carol"),
			endOthers: changePassword, portalEndOthers: changePassword,
		},
		Objects: map[string]attack.Object{
			"engagement": {New: h.newEngagement, Missing: h.missing("id"), Read: getEngagement, Owners: staffOwners},
			"finding":    {New: h.newFinding, Missing: h.missing("id", "findingId"), Read: getFinding, Owners: staffOwners},
			"file":       {New: h.newFile, Missing: h.missing("id", "fileId"), Read: "GET /api/internal/engagements/{id}/files", Owners: staffOwners},
			"user":       {New: h.newUser, Read: "GET /api/internal/users/{id}", ReadAs: "ada"},
			"visible":    {New: h.newVisible, Missing: h.missing("engagementId"), Read: getVisible, Owners: clientOwners},
			"entry":      {New: h.newEntry, Missing: h.missing("engagementId", "entryId"), Read: getVault, Owners: clientOwners},
		},
	}
}

// hardenx is a stack and the users and clients that take part in the attack.
type hardenx struct {
	*stack
	t        *testing.T
	password sql.NullString // hash of hardenxPassword, which every added user has
	users    map[string]id.ID
	clients  map[string]id.ID // by the name of the portal user
}

func (h *hardenx) addUser(name string, role identity.Role) {
	h.t.Helper()
	uid := mustNewID(h.t)
	if err := store.New(h.db).CreateUser(h.t.Context(), store.CreateUserParams{
		ID: uid, Email: name + "@example.test", DisplayName: name, Role: string(role), PasswordHash: h.password,
	}); err != nil {
		h.t.Fatal(err)
	}
	dbtest.AddMFAFactor(h.t, h.db, uid)
	h.users[name] = uid
}

// addClient creates a client with one portal user.
func (h *hardenx) addClient(name string) {
	h.t.Helper()
	h.addUser(name, identity.RoleClient)
	cid, err := dbtest.LinkPortalUser(h.t.Context(), h.db, h.users[name])
	if err != nil {
		h.t.Fatal(err)
	}
	h.clients[name] = cid
}

func (h *hardenx) login(user string, a session.Attrs) (string, error) {
	return h.sessions.Create(h.t.Context(), store.New(h.db), h.users[user], a, session.Meta{ClientIP: "198.51.100.1"})
}

// session is a user after a complete sign-in.
func (h *hardenx) session(user, role string) attack.Actor {
	return h.cookie(attack.Actor{Name: user, Role: role}, user, func() session.Attrs { return session.Full(time.Now()) })
}

// beforeMFA is a user whose second factor is still pending.
func (h *hardenx) beforeMFA(user string) attack.Actor {
	return h.cookie(attack.Actor{Name: user + " (before MFA)", User: user, Role: "before MFA"}, user,
		func() session.Attrs { return session.Partial(time.Time{}) })
}

func (h *hardenx) cookie(a attack.Actor, user string, attrs func() session.Attrs) attack.Actor {
	a.Sees = user + "@example.test"
	a.Login = func() (attack.Auth, error) {
		token, err := h.login(user, attrs())
		return func(r *http.Request) error { withCookie(token)(r); return nil }, err
	}
	return a
}

// token is a user with an API token. The token cannot read the session, so the
// login is checked with the name of an engagement that only this user sees.
func (h *hardenx) token(user, scope string) attack.Actor {
	h.t.Helper()
	sees := "0 only for " + user + "'s " + scope + " token"
	h.engagement(sees, user)
	s, err := h.login(user, session.Full(time.Now()))
	if err != nil {
		h.t.Fatal(err)
	}
	_, secret := h.newToken(h.t, s, scope)
	return attack.Actor{
		Name: user + " (" + scope + " token)", User: user, Role: scope + " token",
		LoginCheck: listEngagements, Sees: sees,
		Login: func() (attack.Auth, error) {
			return func(r *http.Request) error { r.Header.Set("Authorization", "Bearer "+secret); return nil }, nil
		},
	}
}

func onPortal(a attack.Actor) attack.Actor {
	a.LoginCheck = getPortalSession
	return a
}

func (h *hardenx) missing(names ...string) attack.Params {
	h.t.Helper()
	p := attack.Params{}
	for _, name := range names {
		p[name] = mustNewID(h.t).String()
	}
	return p
}

func (h *hardenx) engagementFor(client id.ID, name, owner string) id.ID {
	h.t.Helper()
	return h.created(h.t, h.admin, "/api/internal/engagements",
		fmt.Sprintf(`{"client_id":%q,"name":%q,"owner_id":%q}`, client, name, h.users[owner]))
}

func (h *hardenx) engagement(name, owner string) id.ID {
	h.t.Helper()
	client := h.created(h.t, h.admin, "/api/internal/clients", fmt.Sprintf(`{"name":"Client %s"}`, mustNewID(h.t)))
	return h.engagementFor(client, name, owner)
}

func (h *hardenx) newEngagement(owner, marker string) (attack.Params, error) {
	return attack.Params{"id": h.engagement(marker, owner).String()}, nil
}

func (h *hardenx) newFinding(owner, marker string) (attack.Params, error) {
	eid := h.engagement("Web", owner).String()
	fid := h.created(h.t, h.admin, "/api/internal/engagements/"+eid+"/findings", fmt.Sprintf(`{"title":%q,"severity":"high"}`, marker))
	return attack.Params{"id": eid, "findingId": fid.String(), "version": "1"}, nil
}

func (h *hardenx) newFile(owner, marker string) (attack.Params, error) {
	eid := h.engagement("Web", owner).String()
	fid := h.createdRaw(h.t, h.admin, "/api/internal/engagements/"+eid+"/files?filename="+marker+".txt",
		"application/octet-stream", []byte(marker))
	return attack.Params{"id": eid, "fileId": fid.String()}, nil
}

func (h *hardenx) newUser(_, marker string) (attack.Params, error) {
	name := strings.ToLower(marker)
	h.addUser(name, identity.RolePentester)
	_, err := h.db.ExecContext(h.t.Context(), "UPDATE users SET display_name = ? WHERE id = ?", marker, h.users[name])
	return attack.Params{"id": h.users[name].String()}, err
}

// newVisible creates an engagement that the portal shows to the client.
func (h *hardenx) newVisible(client, marker string) (attack.Params, error) {
	eid := h.engagementFor(h.clients[client], marker, "pete")
	h.setState(h.t, eid, "testing")
	return attack.Params{"engagementId": eid.String()}, nil
}

func (h *hardenx) newEntry(client, marker string) (attack.Params, error) {
	p, err := h.newVisible(client, "Shop")
	if err != nil {
		return nil, err
	}
	s, err := h.login(client, session.Full(time.Now()))
	if err != nil {
		return nil, err
	}
	p["entryId"] = h.createdPortal(h.t, s, "/api/portal/engagements/"+p["engagementId"]+"/vault",
		fmt.Sprintf(`{"label":%q,"kind":"password","secret":"not a real one"}`, marker)).String()
	p["version"] = "1"
	return p, nil
}
