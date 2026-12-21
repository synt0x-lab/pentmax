package backup

// class says what a backup does with a table.
type class int

const (
	// data tables are copied row by row and restored with plain INSERTs.
	data class = iota + 1
	// seeded tables are copied like data, but a migration inserts a row
	// into them, so the restore replaces that row (INSERT … ON DUPLICATE
	// KEY UPDATE) instead of failing on it.
	seeded
	// excluded tables hold short-lived state that must not survive a
	// restore: sessions (everyone signs in again), ceremonies and
	// reservations that expire within minutes or hours.
	excluded
)

// versionTable is goose's bookkeeping; a restore rebuilds it by running
// the migrations, so it is never copied.
const versionTable = "goose_db_version"

// tables classifies every table of the schema. A table the schema has and
// this map does not is refused by Create, and a test compares the map with
// the migrated schema, so a new migration must decide here whether its
// tables belong in a backup.
var tables = map[string]class{
	"instance":                      data,
	"users":                         data,
	"sessions":                      excluded, // sign-in state; a restore signs everyone out
	"audit_events":                  data,
	"audit_chain_head":              seeded,   // the audit log migration inserts the empty head
	"signin_unknown_attempts":       excluded, // keyed by a per-process HMAC key that is gone after a restart
	"clients":                       data,
	"client_contacts":               data,
	"engagements":                   data,
	"engagement_assignments":        data,
	"scope_items":                   data,
	"attachments":                   data,
	"testing_authorizations":        data,
	"testing_windows":               data,
	"emergency_contacts":            data,
	"engagement_timeline":           data,
	"findings":                      data,
	"finding_assets":                data,
	"evidence":                      data,
	"upload_reservations":           excluded, // quota held by uploads in flight, expires on its own
	"finding_templates":             data,
	"finding_template_translations": data,
	"organization_settings":         seeded, // 00017 inserts the default settings
	"finding_editors":               data,
	"finding_comments":              data,
	"jobs":                          data,
	"report_templates":              data,
	"report_template_versions":      data,
	"report_summaries":              data,
	"report_versions":               data,
	"mfa_totp":                      data,
	"mfa_totp_enrolments":           excluded, // an enrolment in progress belongs to a session
	"webauthn_credentials":          data,
	"webauthn_challenges":           excluded, // a ceremony in progress belongs to a session
	"mfa_recovery_codes":            data,
	"portal_invitations":            data,
	"questionnaire_templates":       data,
	"questionnaires":                data,
	"vault_entries":                 data,
	"report_publications":           data,
	"report_downloads":              data,
	"report_version_findings":       data,
	"finding_remediation_events":    data,
	"retests":                       data,
	"retest_findings":               data,
	"retest_evidence":               data,
	"api_tokens":                    data,
	"password_resets":               excluded, // a link valid for minutes; its mail is gone after a restart anyway
	"tool_imports":                  data,
	"checklist_templates":           data,
	"checklist_runs":                data,
	"checklist_items":               data,
	"checklist_item_findings":       data,
	"backup_runs":                   data,
}

// Key rings whose key IDs the data refers to. A restore refuses to start
// when the configuration lacks a key that a copied row needs.
const (
	RingAudit   = "audit"
	RingStorage = "storage"
	RingMFA     = "mfa"
	RingVault   = "vault"
)

// keyColumn is a column holding the ID of a key from a ring.
type keyColumn struct {
	ring, table, column string
}

// keyColumns lists every key ID column of the copied tables; a test fails
// when the schema has a key_id column in a copied table that is missing
// here.
var keyColumns = []keyColumn{
	{RingAudit, "audit_events", "key_id"},
	{RingStorage, "attachments", "key_id"},
	{RingMFA, "mfa_totp", "key_id"},
	{RingMFA, "webauthn_credentials", "key_id"},
	{RingVault, "vault_entries", "key_id"},
}

// blobTable names a table whose rows each own a blob in a store, the
// column with the blob's name (the row ID) and the column from which the
// blob's exact size follows.
type blobTable struct {
	table   string
	prefix  string // member directory in the archive
	idCol   string
	sizeCol string
}

// Member directories of the blobs.
const (
	prefixFiles     = "files/"
	prefixTemplates = "templates/"
)

var blobTables = []blobTable{
	// Encrypted attachment blobs; their size is the ciphertext size of the
	// plaintext size the row records.
	{table: "attachments", prefix: prefixFiles, idCol: "id", sizeCol: "size_bytes"},
	// Report template versions: a canonical tar whose size the row records.
	{table: "report_template_versions", prefix: prefixTemplates, idCol: "id", sizeCol: "size"},
}
