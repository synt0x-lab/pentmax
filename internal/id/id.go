// Package id provides the primary-key type of Pentmax: a UUIDv7 (RFC 9562)
// stored as BINARY(16) in MySQL and rendered in the canonical textual form
// in APIs.
//
// UUIDv7 values start with a 48-bit Unix millisecond timestamp, so new rows
// are appended to the end of InnoDB's clustered index instead of causing
// random page splits, and the remaining 74 bits are random, so identifiers
// are not enumerable. The embedded timestamp reveals
// the creation time to anyone who sees the identifier; this is accepted.
package id

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// canonicalLen is the length of the textual form
// xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx.
const canonicalLen = 36

var (
	// ErrInvalid is returned for values that are not a canonical UUIDv7.
	ErrInvalid = errors.New("invalid identifier")

	// zero is the all-zero value used for "no identifier".
	zero ID
)

// ID is a UUIDv7. The zero value means "no identifier" and is rejected by
// Value, so it can never be written to the database by accident.
type ID [16]byte

// New returns a new UUIDv7. Values created by one process are strictly
// increasing (google/uuid keeps a monotonic sub-millisecond counter).
func New() (ID, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return zero, fmt.Errorf("generating identifier: %w", err)
	}
	return ID(u), nil
}

// Parse accepts only the canonical 36-character form (either letter case)
// of a version 7, RFC 9562 variant UUID. The URN, braced and hyphen-less
// forms accepted by many libraries are rejected so that every identifier has
// exactly one textual representation.
func Parse(s string) (ID, error) {
	if len(s) != canonicalLen {
		return zero, ErrInvalid
	}
	u, err := uuid.Parse(s)
	if err != nil {
		return zero, ErrInvalid
	}
	return fromUUID(u)
}

// FromBytes converts a 16-byte database value.
func FromBytes(b []byte) (ID, error) {
	u, err := uuid.FromBytes(b)
	if err != nil {
		return zero, ErrInvalid
	}
	return fromUUID(u)
}

func fromUUID(u uuid.UUID) (ID, error) {
	if u.Version() != 7 || u.Variant() != uuid.RFC4122 {
		return zero, ErrInvalid
	}
	return ID(u), nil
}

// IsZero reports whether id is the zero value.
func (id ID) IsZero() bool {
	return id == zero
}

// String returns the canonical lower-case textual form.
func (id ID) String() string {
	return uuid.UUID(id).String()
}

// Time returns the creation time embedded in the identifier (millisecond
// precision, UTC).
func (id ID) Time() time.Time {
	ms := int64(id[0])<<40 | int64(id[1])<<32 | int64(id[2])<<24 |
		int64(id[3])<<16 | int64(id[4])<<8 | int64(id[5])
	return time.UnixMilli(ms).UTC()
}

// MarshalText implements encoding.TextMarshaler (JSON, YAML, …).
func (id ID) MarshalText() ([]byte, error) {
	if id.IsZero() {
		return nil, ErrInvalid
	}
	return []byte(id.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler using Parse.
func (id *ID) UnmarshalText(b []byte) error {
	v, err := Parse(string(b))
	if err != nil {
		return err
	}
	*id = v
	return nil
}

// Value implements driver.Valuer: the identifier is stored as BINARY(16).
func (id ID) Value() (driver.Value, error) {
	if id.IsZero() {
		return nil, fmt.Errorf("%w: zero value", ErrInvalid)
	}
	return id[:], nil
}

// Scan implements sql.Scanner for BINARY(16) columns. NULL is rejected; use
// a nullable wrapper for optional references.
func (id *ID) Scan(src any) error {
	b, ok := src.([]byte)
	if !ok {
		return fmt.Errorf("%w: cannot scan %T", ErrInvalid, src)
	}
	v, err := FromBytes(b)
	if err != nil {
		return err
	}
	*id = v
	return nil
}
