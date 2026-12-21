package migrations

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"
)

// GoMigration is a migration written in Go. It is used only for statements
// that sqlc's schema parser cannot read (CREATE TRIGGER): sqlc reads the
// .sql files, so a trigger in a .sql migration would break code generation.
// The statements stay plain SQL constants and are reviewed like .sql files.
type GoMigration struct {
	Version int64
	// Name follows the file-name rule of the .sql migrations, without the
	// extension, so status output looks the same.
	Name string
	Up   []string
	Down []string
}

// Go lists the Go migrations. Their versions continue the sequence of the
// .sql files without gaps (enforced by tests).
var Go = []GoMigration{
	{
		Version: 4,
		Name:    "00004_audit_triggers",
		// Append-only audit log. The triggers fire for every
		// account, including the migration account; the application account
		// cannot drop them because it has no TRIGGER, DROP or ALTER privilege.
		// TRUNCATE needs DROP and is therefore refused as well. Creating
		// triggers with binary logging enabled requires the server option
		// log_bin_trust_function_creators=ON (deploy/compose.yaml).
		Up: []string{
			`CREATE TRIGGER tr_audit_events_no_update BEFORE UPDATE ON audit_events FOR EACH ROW
				SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_events is append-only'`,
			`CREATE TRIGGER tr_audit_events_no_delete BEFORE DELETE ON audit_events FOR EACH ROW
				SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_events is append-only'`,
			`CREATE TRIGGER tr_audit_chain_head_no_delete BEFORE DELETE ON audit_chain_head FOR EACH ROW
				SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_chain_head cannot be deleted'`,
		},
		Down: []string{
			`DROP TRIGGER tr_audit_chain_head_no_delete`,
			`DROP TRIGGER tr_audit_events_no_delete`,
			`DROP TRIGGER tr_audit_events_no_update`,
		},
	},
	{
		Version: 11,
		Name:    "00011_report_version_triggers",
		// A final report version cannot change. The
		// service refuses it already; the trigger also refuses a direct
		// UPDATE, from a compromised application account or an injection,
		// that would point a delivered version at another PDF or hash.
		// DELETE stays possible: the purge removes final versions, and the
		// service refuses to delete them otherwise.
		Up: []string{
			`CREATE TRIGGER tr_report_versions_final BEFORE UPDATE ON report_versions FOR EACH ROW
				BEGIN
					IF OLD.finalized_at IS NOT NULL THEN
						SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'a final report version cannot change';
					END IF;
				END`,
		},
		Down: []string{
			`DROP TRIGGER tr_report_versions_final`,
		},
	},
}

// GooseMigrations converts Go to goose migrations. MySQL commits DDL
// implicitly, so the statements run without a transaction.
func GooseMigrations() []*goose.Migration {
	out := make([]*goose.Migration, 0, len(Go))
	for _, m := range Go {
		out = append(out, goose.NewGoMigration(m.Version,
			&goose.GoFunc{Mode: goose.TransactionDisabled, RunDB: execAll(m.Name, m.Up)},
			&goose.GoFunc{Mode: goose.TransactionDisabled, RunDB: execAll(m.Name, m.Down)},
		))
	}
	return out
}

func execAll(name string, stmts []string) func(context.Context, *sql.DB) error {
	return func(ctx context.Context, db *sql.DB) error {
		for i, stmt := range stmts {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("%s statement %d: %w", name, i+1, err)
			}
		}
		return nil
	}
}
