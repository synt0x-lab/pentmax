//go:build integration

package server

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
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
)

// notAttacked is how many routes of the server have no rule here yet. A new route
// changes the number: write a rule for it, or raise the number on purpose.
const notAttacked = 223

// proofs says which defence holds which route. Each pair is proven alone: without
// the defence, an attack on this one route must succeed. The value names the
// weakened queries that the attack must reach.
var proofs = map[string][]string{
	"assignment-scope @ " + getEngagement: {"GetEngagement"},
	"assignment-scope @ " + postFile:      {"LockEngagement"},
	"assignment-scope @ " + getFile:       {"GetAttachment"},
	"assignment-scope @ " + deleteFile:    {"LockEngagement"},
	"assignment-scope @ " + getFinding:    {"GetFinding"},
	"assignment-scope @ " + putFinding:    {"LockEngagement", "GetFinding"},
	"assignment-scope @ " + deleteFinding: {"LockEngagement"},

	"finding-in-engagement @ " + deleteFinding: {"LockFinding", "DeleteFinding"},

	"client-scope @ " + getVisible: {"PortalGetEngagement"},
	// Either query alone still holds: the first one looks for the engagement.
	"client-scope @ " + getVault:    {"PortalGetEngagement", "PortalListVaultEntries"},
	"client-scope @ " + putEntry:    {"PortalLockVaultEntry"},
	"client-scope @ " + deleteEntry: {"PortalLockVaultEntry"},

	"admin-only @ " + getUsers:    nil,
	"admin-only @ " + patchUser:   nil,
	"mfa-step @ " + getUsers:      nil,
	"mfa-step @ " + patchUser:     nil,
	"token-scope @ " + putFinding: nil,
}

// unproven gives the reason for each route under attack that has no proof.
var unproven = map[string]string{}

// TestHardenx attacks the complete application, and then each route once without
// each defence that holds it.
func TestHardenx(t *testing.T) {
	attack.Prove(t, hardenxSpec, slices.Sorted(maps.Keys(proofs))...)
}

// withoutProof returns the routes that neither have a proof nor a reason, and the
// reasons that are empty or not needed.
func withoutProof(routes []string, proofs map[string][]string, reasons map[string]string) []string {
	proven := map[string]bool{}
	for pair := range proofs {
		_, route, _ := strings.Cut(pair, " @ ")
		proven[route] = true
	}
	bad := slices.DeleteFunc(slices.Sorted(maps.Keys(reasons)), func(route string) bool {
		return reasons[route] != "" && !proven[route] && slices.Contains(routes, route)
	})
	for _, route := range routes {
		if _, ok := reasons[route]; !ok && !proven[route] {
			bad = append(bad, route)
		}
	}
	return bad
}

// hardenxSpec describes the application to gohardenx. The parameter off is empty or
// a key of proofs.
func hardenxSpec(t *testing.T, off string) attack.Spec {
	t.Helper()
	var w weakened
	name, route, _ := strings.Cut(off, " @ ")
	if off != "" {
		mustRun, known := proofs[off]
		d, ok := defences[name]
		if !known || !ok {
			t.Fatalf("unknown defence %q", off)
		}
		var err error
		if w, err = weaken(d, storeQueries(t), mustRun); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	h := &hardenx{stack: newWeakStack(t, w), t: t, users: map[string]id.ID{}, clients: map[string]id.ID{}}
	h.users["ada"], h.users["pete"], h.users["paul"] = h.adminID, h.peteID, h.paul
	h.addUser("hana", identity.RoleAdmin)
	h.addClient("carol")
	h.addClient("dave")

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
	}
	if off == "" {
		h.checkCoverage(slices.Sorted(maps.Keys(rules)))
	} else {
		rule, ok := rules[route]
		if !ok {
			t.Fatalf("%s: the route has no rule", off)
		}
		rules = access.Rules{route: rule}
	}

	ifMatch := map[string]string{"If-Match": `"{version}"`}
	staffOwners, clientOwners := []string{"pete", "paul"}, []string{"carol", "dave"}
	return attack.Spec{
		Target:     attack.Handler(h.srv.Handler()),
		Routes:     slices.Collect(maps.Keys(rules)),
		LoginCheck: "GET /api/internal/session",
		Actors: []attack.Actor{
			h.session("ada", "admin"), h.session("pete", "pentester"), h.session("paul", "pentester"),
			h.token("pete", "read"), h.token("pete", "write"),
			h.beforeMFA("pete"), h.beforeMFA("hana"),
			onPortal(h.session("carol", "client")), onPortal(h.session("dave", "client")), onPortal(h.beforeMFA("carol")),
		},
		Rules: rules,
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
	t       *testing.T
	users   map[string]id.ID
	clients map[string]id.ID // by the name of the portal user
}

// checkCoverage says what the attack leaves out, and fails when that changes.
func (h *hardenx) checkCoverage(attacked []string) {
	h.t.Helper()
	if bad := withoutProof(attacked, proofs, unproven); len(bad) > 0 {
		h.t.Errorf("give these routes a proof, or a reason in unproven: %v", bad)
	}
	var rest []string
	for _, r := range h.srv.Routes() {
		if !slices.Contains(attacked, r.Pattern) {
			rest = append(rest, r.Pattern)
		}
	}
	h.t.Logf("%d of %d routes are attacked; nothing is known here about the other %d:\n%s",
		len(attacked), len(attacked)+len(rest), len(rest), strings.Join(rest, "\n"))
	if len(rest) != notAttacked {
		h.t.Errorf("%d routes are not attacked, but notAttacked is %d", len(rest), notAttacked)
	}
}

func (h *hardenx) addUser(name string, role identity.Role) {
	h.t.Helper()
	uid := mustNewID(h.t)
	if err := store.New(h.db).CreateUser(h.t.Context(), store.CreateUserParams{
		ID: uid, Email: name + "@example.test", DisplayName: name, Role: string(role),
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
		LoginCheck: "GET /api/internal/engagements", Sees: sees,
		Login: func() (attack.Auth, error) {
			return func(r *http.Request) error { r.Header.Set("Authorization", "Bearer "+secret); return nil }, nil
		},
	}
}

func onPortal(a attack.Actor) attack.Actor {
	a.LoginCheck = "GET /api/portal/session"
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
