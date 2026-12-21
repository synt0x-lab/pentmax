package db

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// scopedTables are the tables whose rows belong to an engagement and may
// only be read or changed through the internal query scope
// (policy.InternalScope). Every new table that
// references an engagement is added here in the same change (scope items,
// findings, …); TestScopedTablesCoverEngagementBoundTables fails for a
// table with a foreign key to engagements that is missing. clients and client_contacts are not engagement-bound, but
// the reads of clients that pentesters use are scoped through engagements
// and therefore checked as well.
var scopedTables = []string{
	"engagements", "engagement_assignments", "scope_items", "attachments",
	"testing_authorizations", "testing_windows", "emergency_contacts", "engagement_timeline",
	"findings", "finding_assets", "evidence", "upload_reservations", "finding_editors", "finding_comments",
	"report_summaries", "report_versions", "questionnaires", "vault_entries",
	"report_publications", "report_downloads", "report_version_findings", "finding_remediation_events",
	"retests", "retest_findings", "retest_evidence", "tool_imports",
	"checklist_runs", "checklist_items", "checklist_item_findings",
}

// The two parts of the mandatory predicate of a scoped query, as they appear
// after whitespace normalization. See policy.InternalScope.
const (
	scopeAllArg  = "CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1"
	scopeUserArg = "sqlc.arg(scope_user_id)"
	// portalScopeArg is the predicate of the portal query scope
	// (policy.PortalScope): the client of the portal user.
	portalScopeArg = "= sqlc.arg(portal_client_id)"
	// portalPrefix names the portal's queries over client data.
	portalPrefix = "Portal"
)

// A query over an engagement-bound table without a scope predicate says why,
// in one of two forms.
//
// Keyed by an object that a scoped query locked or read before, naming
// those queries; TestLockedQueriesAreReachedOnlyAfterTheirLock checks that
// every Go caller reaches one of them:
//
//	-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
//
// Or not reachable with a caller's scope at all, in a fixed category with a
// reason:
//
//	-- scope: unscoped: maintenance: retention purge run by the server
var (
	lockedByMarker = regexp.MustCompile(`(?m)^[ \t]*--[ \t]*scope:[ \t]*locked-by:[ \t]*(\S.*)$`)
	unscopedMarker = regexp.MustCompile(`(?m)^[ \t]*--[ \t]*scope:[ \t]*unscoped:[ \t]*(` + strings.Join(unscopedCategories, "|") + `):[ \t]*(\S.{9,})$`)
	anyMarker      = regexp.MustCompile(`(?m)^[ \t]*--[ \t]*scope:`)
)

// unscopedCategories are the reasons a query may run without a caller's
// scope: the job worker, the maintenance loop, a command-line tool, an
// admin-only route that returns no engagement data, organization-wide data.
var unscopedCategories = []string{"job", "maintenance", "cli", "admin-only", "organization-wide"}

// lockedByNames returns the queries a locked-by marker names, or nil.
func lockedByNames(comments string) []string {
	m := lockedByMarker.FindStringSubmatch(comments)
	if m == nil {
		return nil
	}
	var out []string
	for n := range strings.SplitSeq(m[1], ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// exempt reports whether q carries a well-formed exemption marker.
func exempt(q sqlQuery) bool {
	return lockedByNames(q.comments) != nil || unscopedMarker.MatchString(q.comments)
}

type sqlQuery struct {
	file, name string
	comments   string // the comment lines of the query
	body       string // the SQL without comments, whitespace-normalized
}

var queryName = regexp.MustCompile(`(?m)^--\s*name:\s*(\S+)`)

// parseQueries splits a sqlc query file into its named queries.
func parseQueries(file, src string) []sqlQuery {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	locs := queryName.FindAllStringSubmatchIndex(src, -1)
	queries := make([]sqlQuery, 0, len(locs))
	for i, loc := range locs {
		end := len(src)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		q := sqlQuery{file: file, name: src[loc[2]:loc[3]]}
		var comments, body []string
		for line := range strings.SplitSeq(src[loc[1]:end], "\n") {
			if t := strings.TrimSpace(line); strings.HasPrefix(t, "--") {
				comments = append(comments, t)
			} else {
				body = append(body, t)
			}
		}
		q.comments = strings.Join(comments, "\n")
		q.body = strings.Join(strings.Fields(strings.Join(body, " ")), " ")
		queries = append(queries, q)
	}
	return queries
}

// scopeViolation returns why q breaks the scoping rule, or "".
func scopeViolation(q sqlQuery, tables []string) string {
	hasAll := strings.Contains(q.body, scopeAllArg)
	hasUser := strings.Contains(q.body, scopeUserArg)
	if hasAll != hasUser || (strings.Contains(q.body, "scope_all") && !hasAll) {
		return "uses only part of the scope predicate"
	}
	// The portal's queries take the portal scope and never the internal one
	// (separate surfaces), and only they may use it.
	hasPortal := strings.Contains(q.body, portalScopeArg)
	isPortal := strings.HasPrefix(q.name, portalPrefix)
	switch {
	case isPortal && (!hasPortal || hasAll):
		return "is a portal query without the portal scope predicate, or with the internal one"
	case !isPortal && strings.Contains(q.body, "portal_client_id"):
		return "uses the portal scope but its name does not start with " + portalPrefix
	case isPortal && anyMarker.MatchString(q.comments):
		return "is a portal query and cannot be exempt from the portal scope"
	case anyMarker.MatchString(q.comments) && !exempt(q):
		return "has a malformed scope marker (locked-by: <queries>, or unscoped: <" + strings.Join(unscopedCategories, "|") + ">: <reason>)"
	}
	for _, table := range tables {
		ref := regexp.MustCompile(`(?i)\b(FROM|JOIN|UPDATE|INTO)\s+` + "`?" + regexp.QuoteMeta(table) + "`?" + `\b`)
		if !ref.MatchString(q.body) {
			continue
		}
		if hasAll || hasPortal || exempt(q) {
			return ""
		}
		return "touches engagement-bound table " + table + " without the query scope or a '-- scope:' marker"
	}
	return ""
}

// TestQueriesAreScoped enforces query-level scoping for every sqlc query:
// a query over an engagement-bound table must take the scope arguments, or
// say why it is exempt.
func TestQueriesAreScoped(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join("queries", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no query files found: %v", err)
	}
	var all []sqlQuery
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, parseQueries(filepath.Base(f), string(src))...)
	}
	if len(all) == 0 {
		t.Fatal("no queries parsed")
	}
	scoped := map[string]bool{}
	for _, q := range all {
		if strings.Contains(q.body, scopeAllArg) || strings.Contains(q.body, portalScopeArg) {
			scoped[q.name] = true
		}
	}
	for _, q := range all {
		if why := scopeViolation(q, scopedTables); why != "" {
			t.Errorf("%s: query %s %s", q.file, q.name, why)
		}
		// A lock named by a marker must itself be scoped.
		for _, l := range lockedByNames(q.comments) {
			if !scoped[l] {
				t.Errorf("%s: query %s is locked-by %s, which is not a scoped query", q.file, q.name, l)
			}
		}
	}
}

// tableStatement finds the table of a CREATE TABLE or ALTER TABLE
// statement; foreignKey finds the tables it references.
var (
	tableStatement = regexp.MustCompile(`(?is)\b(?:CREATE|ALTER)\s+TABLE\s+` + "`?" + `(\w+)` + "`?" + `\b`)
	foreignKey     = regexp.MustCompile(`(?i)\bREFERENCES\s+` + "`?" + `(\w+)` + "`?" + `\s*\(`)
)

// tableReferences returns, for every table of the migrations, the tables
// it references by foreign keys (CREATE TABLE and ALTER TABLE). Statements
// are split at semicolons, which migration comments must not contain
// (migrations package rule).
func tableReferences(t *testing.T) map[string]map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("migrations", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}
	out := map[string]map[string]bool{}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for stmt := range strings.SplitSeq(string(src), ";") {
			m := tableStatement.FindStringSubmatch(stmt)
			if m == nil {
				continue
			}
			table := strings.ToLower(m[1])
			if out[table] == nil {
				out[table] = map[string]bool{}
			}
			for _, ref := range foreignKey.FindAllStringSubmatch(stmt, -1) {
				out[table][strings.ToLower(ref[1])] = true
			}
		}
	}
	return out
}

// TestScopedTablesCoverEngagementBoundTables closes the gap of the manual
// list: a new table with a foreign key to engagements must be in
// scopedTables (threat model). A table that references
// another engagement-bound table (evidence → finding) must also reference
// engagements itself, so that no table is bound only indirectly and
// escapes both this scan and the scope predicate.
func TestScopedTablesCoverEngagementBoundTables(t *testing.T) {
	t.Parallel()

	refs := tableReferences(t)
	if !refs["scope_items"]["engagements"] || !refs["engagement_timeline"]["engagements"] || !refs["evidence"]["findings"] {
		t.Fatalf("migration scan misses known references: %v", refs)
	}
	for table, to := range refs {
		if to["engagements"] && !slices.Contains(scopedTables, table) {
			t.Errorf("table %s references engagements but is not in scopedTables", table)
		}
		for ref := range to {
			if ref != "engagements" && slices.Contains(scopedTables, ref) && !to["engagements"] {
				t.Errorf("table %s references the engagement-bound table %s but not engagements: give it an engagement_id", table, ref)
			}
		}
	}
}

func TestScopeViolation(t *testing.T) {
	t.Parallel()

	const src = `-- name: Scoped :one
-- Assigned engagements only.
SELECT e.id FROM engagements e
WHERE e.id = sqlc.arg(id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: Unscoped :many
SELECT id FROM engagements;

-- name: Exempt :exec
-- scope: unscoped: maintenance: retention purge run by the server, no request
DELETE FROM engagements WHERE purge_after < ?;

-- name: ShortReason :exec
-- scope: unscoped: job: why
DELETE FROM engagements WHERE purge_after < ?;

-- name: NoCategory :exec
-- scope: unscoped: retention purge run by the server, no request
DELETE FROM engagements WHERE purge_after < ?;

-- name: UnknownCategory :exec
-- scope: unscoped: convenience: nobody will notice this one
DELETE FROM engagements WHERE purge_after < ?;

-- name: Locked :exec
-- scope: locked-by: Scoped, PortalScoped
UPDATE engagements SET name = ? WHERE id = ?;

-- name: LockedByNothing :exec
-- scope: locked-by:
UPDATE engagements SET name = ? WHERE id = ?;

-- name: HalfScope :one
SELECT e.id FROM engagements e WHERE CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1;

-- name: WrongPredicate :one
SELECT e.id FROM engagements e WHERE sqlc.arg(scope_all) OR e.id = sqlc.arg(scope_user_id);

-- name: Joined :many
SELECT f.id FROM findings f
JOIN ` + "`engagements`" + ` e ON e.id = f.engagement_id;

-- name: Insert :exec
INSERT INTO engagements (id) VALUES (?);

-- name: OtherTable :one
-- Mentions engagements only in a comment and a column name.
SELECT engagements_count FROM users WHERE id = ?;

-- name: PortalScoped :many
SELECT e.id FROM engagements e WHERE e.client_id = sqlc.arg(portal_client_id);

-- name: PortalWithoutScope :many
SELECT e.id FROM engagements e;

-- name: PortalBothScopes :many
SELECT e.id FROM engagements e WHERE e.client_id = sqlc.arg(portal_client_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1 OR e.id = sqlc.arg(scope_user_id));

-- name: PortalExempt :many
-- scope: unscoped: job: a portal query that tries to opt out
SELECT e.id FROM engagements e;

-- name: PortalLocked :many
-- scope: locked-by: Scoped
SELECT e.id FROM engagements e;

-- name: NotPortalButPortalScope :many
SELECT e.id FROM engagements e WHERE e.client_id = sqlc.arg(portal_client_id);
`
	want := map[string]bool{
		"Scoped": false, "Unscoped": true, "Exempt": false, "ShortReason": true, "NoCategory": true, "UnknownCategory": true,
		"Locked": false, "LockedByNothing": true, "PortalLocked": true,
		"HalfScope": true, "WrongPredicate": true, "Joined": true, "Insert": true, "OtherTable": false,
		"PortalScoped": false, "PortalWithoutScope": true, "PortalBothScopes": true, "PortalExempt": true,
		"NotPortalButPortalScope": true,
	}
	queries := parseQueries("fixture.sql", src)
	if len(queries) != len(want) {
		t.Fatalf("parsed %d queries, want %d", len(queries), len(want))
	}
	for _, q := range queries {
		got := scopeViolation(q, []string{"engagements"}) != ""
		if got != want[q.name] {
			t.Errorf("%s: violation = %v, want %v (%q)", q.name, got, want[q.name], scopeViolation(q, []string{"engagements"}))
		}
	}
}
