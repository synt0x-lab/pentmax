package db

import (
	"context"
	"database/sql"
	"fmt"
)

// SchemaSize is the space the application schema takes, as MySQL reports it.
type SchemaSize struct {
	// Bytes is data and indexes of every table.
	Bytes uint64
	// AuditBytes is the audit_events table, which only grows.
	AuditBytes uint64
}

// schemaSizeQuery reads information_schema, which sqlc does not model.
// MySQL caches these statistics (information_schema_stats_expiry, 24 hours
// by default), so the numbers trail the real size by up to a day: good for
// a trend, not for an alarm.
const schemaSizeQuery = `SELECT
  CAST(COALESCE(SUM(data_length + index_length), 0) AS UNSIGNED),
  CAST(COALESCE(SUM(CASE WHEN table_name = 'audit_events' THEN data_length + index_length END), 0) AS UNSIGNED)
FROM information_schema.TABLES
WHERE table_schema = DATABASE()`

// GetSchemaSize reads the size of the connected schema. The application
// account sees the statistics of its own schema only.
func GetSchemaSize(ctx context.Context, pool *sql.DB) (SchemaSize, error) {
	var s SchemaSize
	if err := pool.QueryRowContext(ctx, schemaSizeQuery).Scan(&s.Bytes, &s.AuditBytes); err != nil {
		return SchemaSize{}, fmt.Errorf("reading schema size: %w", err)
	}
	return s, nil
}
