package policy

import (
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

// InternalScope is the set of engagement-bound objects an internal user may
// access: admins all of them, pentesters only
// those of engagements they are assigned to.
//
// Object access is enforced in SQL, never by filtering results afterwards.
// Every query over engagement-bound data on the internal surface takes the
// two scope arguments and uses this predicate (e = the engagement row):
//
//	AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
//	     OR EXISTS (SELECT 1 FROM engagement_assignments a
//	                WHERE a.engagement_id = e.id
//	                  AND a.user_id = sqlc.arg(scope_user_id)))
//
// The CAST makes sqlc generate an int64 parameter instead of interface{}.
// Handlers fill the parameters from SQLAll and UserID. A test in
// internal/db rejects queries on scoped tables that lack the arguments.
//
// A row outside the scope is indistinguishable from a missing one: both
// answer 404 (no existence oracle).
type InternalScope struct {
	all bool
	// UserID is the principal; for pentesters it selects the assignments.
	// It is set for admins as well, so that the (ignored) argument is never
	// the zero ID, which the database driver rejects.
	UserID id.ID
}

// InternalScopeFor derives the scope of p. It reports false (no access to
// any engagement-bound object) unless p is a fully signed-in admin or
// pentester, or an API token of one (a token sees what its user
// sees, and its route policies limit what it may do); callers answer 404
// then. Clients never get an internal scope: the portal has its own
// queries scoped by client.
func InternalScopeFor(p identity.Principal) (InternalScope, bool) {
	switch {
	case p.UserID.IsZero():
		return InternalScope{}, false
	case p.State == identity.StateFull:
	case p.State == identity.StateToken && !p.TokenID.IsZero():
	default:
		return InternalScope{}, false
	}
	switch p.Role {
	case identity.RoleAdmin:
		return InternalScope{all: true, UserID: p.UserID}, true
	case identity.RolePentester:
		return InternalScope{UserID: p.UserID}, true
	case identity.RoleClient:
		return InternalScope{}, false
	default:
		return InternalScope{}, false
	}
}

// JobScope is the scope of a background job that acts for user on an
// object the user was allowed to reach when they asked for the job (the
// report render job): every engagement, so that the job's
// outcome does not depend on later team changes. The job keys every read
// by the object of its payload; it never lists or searches.
func JobScope(user id.ID) InternalScope { return InternalScope{all: true, UserID: user} }

// RetentionScope is the scope of the retention loop, which acts
// for nobody: every engagement, keyed by the engagement it purges. That ID
// fills the ignored user argument, which must not be the zero ID. The loop
// only locks and purges engagements it found due; it reads no content.
func RetentionScope(engagement id.ID) InternalScope {
	return InternalScope{all: true, UserID: engagement}
}

// All reports whether the scope covers every engagement (admin).
func (s InternalScope) All() bool { return s.all }

// ClientNotes reports whether the scope may read the internal notes of a
// client. Pentesters see the name and contacts of their engagements'
// clients, not the notes, which may hold business information.
func (s InternalScope) ClientNotes() bool { return s.all }

// ModeratesComments reports whether the scope may delete the comments of
// other users on findings. Pentesters delete their own only.
func (s InternalScope) ModeratesComments() bool { return s.all }

// SQLAll is the scope_all query argument: 1 for every engagement, 0 for
// assigned ones only.
func (s InternalScope) SQLAll() int64 {
	if s.all {
		return 1
	}
	return 0
}

// PortalScope is the set of objects a portal user may access: those of the
// client its contact belongs to. The client is
// resolved from the contact link on every request, never kept in the
// session, so unlinking a contact takes effect at once.
//
// Every portal query over client data takes the client argument and uses
// the predicate `<client column> = sqlc.arg(portal_client_id)`; a test in
// internal/db rejects portal queries without it. A row of another client is
// indistinguishable from a missing one (404).
type PortalScope struct {
	userID, clientID id.ID
}

// PortalScopeFor derives the scope of p with the client of its contact. It
// reports false (no access to any client data) unless p is a fully
// signed-in client user with a client.
func PortalScopeFor(p identity.Principal, clientID id.ID) (PortalScope, bool) {
	if p.State != identity.StateFull || p.Role != identity.RoleClient || p.UserID.IsZero() || clientID.IsZero() {
		return PortalScope{}, false
	}
	return PortalScope{userID: p.UserID, clientID: clientID}, true
}

// ClientID is the portal_client_id query argument.
func (s PortalScope) ClientID() id.ID { return s.clientID }

// UserID is the signed-in portal user.
func (s PortalScope) UserID() id.ID { return s.userID }
