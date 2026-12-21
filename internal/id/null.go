package id

import (
	"database/sql/driver"
	"fmt"
)

// NullID is an optional reference stored in a nullable BINARY(16) column.
// The zero value is NULL. Unlike sql.NullString, it binds the 16 raw bytes,
// so the value never passes through a character set conversion.
type NullID struct {
	ID    ID
	Valid bool
}

// Optional returns a NullID that is NULL for the zero ID.
func Optional(v ID) NullID {
	return NullID{ID: v, Valid: !v.IsZero()}
}

// Value implements driver.Valuer.
func (n NullID) Value() (driver.Value, error) {
	if !n.Valid {
		return nil, nil
	}
	return n.ID.Value()
}

// Scan implements sql.Scanner. NULL yields an invalid NullID.
func (n *NullID) Scan(src any) error {
	if src == nil {
		*n = NullID{}
		return nil
	}
	var v ID
	if err := v.Scan(src); err != nil {
		return fmt.Errorf("scanning nullable identifier: %w", err)
	}
	*n = NullID{ID: v, Valid: true}
	return nil
}
