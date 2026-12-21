// Package migrations embeds the SQL schema migrations (goose format). Rules, enforced by tests in this package:
//
//   - file names are NNNNN_snake_case.sql with sequential versions 1, 2, 3…,
//     shared with the Go migrations (go_migrations.go), which exist only
//     for CREATE/DROP TRIGGER because sqlc cannot parse triggers;
//   - every file has both a "-- +goose Up" and a "-- +goose Down" section;
//   - every CREATE TABLE states ENGINE=InnoDB and the utf8mb4 charset and
//     collation explicitly;
//   - applied migrations are never edited; changes are new migrations.
//
// Versions 1 to 13 are the schema of the first release, one file per area,
// in the order their foreign keys need. MySQL commits DDL implicitly, so a
// migration that fails half-way cannot be rolled back automatically: on a
// fresh database that means starting over with an empty one. Later
// migrations keep one DDL statement per migration where practical.
package migrations

import "embed"

// FS contains the migration files at its root.
//
//go:embed *.sql
var FS embed.FS
