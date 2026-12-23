package findings

import (
	"database/sql"

	"github.com/synt0x-lab/pentmax/internal/cwe"
)

// ReasonUnknownCWE means that the CWE number is not in the pinned CWE List.
const ReasonUnknownCWE = "unknown_cwe"

// SettleCWE applies the CWE of an input to the stored one of a finding or a
// library template (not valid for a new one): nil keeps it, 0 clears it,
// anything else must be in the pinned list. The stored number itself is always
// accepted, so that an entry a later list no longer has does not block edits of
// the rest. A poor choice (cwe.Entry.Warnings) is not refused.
func SettleCWE(in *int, stored sql.NullInt32) (sql.NullInt32, error) {
	switch {
	case in == nil:
		return stored, nil
	case *in == 0:
		return sql.NullInt32{}, nil
	case stored.Valid && int(stored.Int32) == *in:
		return stored, nil
	}
	if _, ok := cwe.Lookup(*in); !ok {
		return sql.NullInt32{}, fieldErr("cwe", ReasonUnknownCWE)
	}
	return sql.NullInt32{Int32: int32(*in), Valid: true}, nil //nolint:gosec // G115: an ID of the list.
}

// StoredCWE describes a stored CWE number, nil without one.
func StoredCWE(n sql.NullInt32) *cwe.Entry {
	if !n.Valid {
		return nil
	}
	e := cwe.Describe(int(n.Int32))
	return &e
}
