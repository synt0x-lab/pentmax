package policy

import (
	"testing"

	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

func TestInternalScopeFor(t *testing.T) {
	t.Parallel()

	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	tid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	p := func(role identity.Role, state identity.SessionState, u id.ID) identity.Principal {
		return identity.Principal{UserID: u, Role: role, State: state}
	}
	token := func(role identity.Role, u, t id.ID) identity.Principal {
		return identity.Principal{UserID: u, Role: role, State: identity.StateToken, TokenID: t, TokenScope: identity.TokenWrite}
	}
	tests := []struct {
		name    string
		pr      identity.Principal
		ok, all bool
	}{
		{"admin sees all", p(identity.RoleAdmin, identity.StateFull, uid), true, true},
		{"pentester sees assigned", p(identity.RolePentester, identity.StateFull, uid), true, false},
		{"client has no internal scope", p(identity.RoleClient, identity.StateFull, uid), false, false},
		{"partial admin", p(identity.RoleAdmin, identity.StatePartial, uid), false, false},
		{"unknown state", p(identity.RoleAdmin, "bogus", uid), false, false},
		{"unknown role", p("root", identity.StateFull, uid), false, false},
		{"zero user", p(identity.RoleAdmin, identity.StateFull, id.ID{}), false, false},
		{"zero principal", identity.Principal{}, false, false},
		// An API token sees what its user sees.
		{"admin token", token(identity.RoleAdmin, uid, tid), true, true},
		{"pentester token", token(identity.RolePentester, uid, tid), true, false},
		{"client token", token(identity.RoleClient, uid, tid), false, false},
		{"token without id", token(identity.RoleAdmin, uid, id.ID{}), false, false},
		{"token without user", token(identity.RoleAdmin, id.ID{}, tid), false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, ok := InternalScopeFor(tt.pr)
			if ok != tt.ok || s.All() != tt.all {
				t.Fatalf("scope = %+v, %v; want ok=%v all=%v", s, ok, tt.ok, tt.all)
			}
			if !ok {
				if s != (InternalScope{}) {
					t.Errorf("denied scope carries data: %+v", s)
				}
				return
			}
			if s.UserID != uid {
				t.Errorf("UserID = %s, want %s", s.UserID, uid)
			}
			want := int64(0)
			if tt.all {
				want = 1
			}
			if s.SQLAll() != want {
				t.Errorf("SQLAll = %d, want %d", s.SQLAll(), want)
			}
			// Client notes are for admins only.
			if s.ClientNotes() != tt.all {
				t.Errorf("ClientNotes = %v, want %v", s.ClientNotes(), tt.all)
			}
		})
	}
}

func TestZeroInternalScopeIsNarrowest(t *testing.T) {
	t.Parallel()

	var s InternalScope
	if s.All() || s.ClientNotes() || s.SQLAll() != 0 || !s.UserID.IsZero() {
		t.Errorf("zero scope = %+v; must grant nothing", s)
	}
}

func TestPortalScopeFor(t *testing.T) {
	t.Parallel()

	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	cid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	p := func(role identity.Role, state identity.SessionState, u id.ID) identity.Principal {
		return identity.Principal{UserID: u, Role: role, State: state}
	}
	tests := []struct {
		name   string
		pr     identity.Principal
		client id.ID
		ok     bool
	}{
		{"client with a client", p(identity.RoleClient, identity.StateFull, uid), cid, true},
		{"partial client", p(identity.RoleClient, identity.StatePartial, uid), cid, false},
		{"client without a client", p(identity.RoleClient, identity.StateFull, uid), id.ID{}, false},
		{"admin has no portal scope", p(identity.RoleAdmin, identity.StateFull, uid), cid, false},
		{"pentester has no portal scope", p(identity.RolePentester, identity.StateFull, uid), cid, false},
		{"zero user", p(identity.RoleClient, identity.StateFull, id.ID{}), cid, false},
		{"zero principal", identity.Principal{}, cid, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, ok := PortalScopeFor(tt.pr, tt.client)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}
			if ok && (s.ClientID() != tt.client || s.UserID() != tt.pr.UserID) {
				t.Errorf("scope = %+v", s)
			}
			if !ok && (!s.ClientID().IsZero() || !s.UserID().IsZero()) {
				t.Errorf("refused scope is not zero: %+v", s)
			}
		})
	}
}
