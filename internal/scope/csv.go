package scope

import (
	"encoding/csv"
	"errors"
	"io"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits of a CSV import.
const (
	MaxImportBytes = 256 << 10
	MaxImportRows  = 1000
)

// Reasons specific to CSV imports (see the Reason constants).
const (
	ReasonMalformed     = "malformed"
	ReasonUnknownColumn = "unknown_column"
	ReasonMissingColumn = "missing_column"
	ReasonTooManyRows   = "too_many_rows"
	ReasonEmpty         = "empty"
	ReasonDuplicate     = "duplicate"
	ReasonTooLarge      = "too_large"
	ReasonScopeFull     = "scope_full"
)

// RowError reports a problem with one line of a CSV import. Line 1 is the
// header; Field is a column name, or "file" for problems of the whole file.
type RowError struct {
	Row    int
	Field  string
	Reason string
}

// ImportRow is a valid, normalized data line of a CSV import.
type ImportRow struct {
	Row     int
	Target  Target
	InScope bool
	Notes   string
	// Normalized reports that the stored value differs from the input
	// beyond surrounding spaces (e.g. a CIDR with host bits).
	Normalized bool
}

var csvColumns = map[string]bool{"type": true, "value": true, "in_scope": true, "ports": false, "notes": false}

// ParseCSV parses a scope import: a header line naming the columns type,
// value, in_scope (required) and ports, notes (optional), in any order,
// separated by commas or, when the header has no comma, by semicolons (the
// spreadsheet export of many locales). It returns the valid rows and an
// error for every invalid one; callers import nothing when there are
// errors.
func ParseCSV(data string) ([]ImportRow, []RowError) {
	if len(data) > MaxImportBytes {
		return nil, []RowError{{Row: 0, Field: "file", Reason: ReasonTooLarge}}
	}
	data = strings.TrimPrefix(data, "\ufeff")
	header, _, _ := strings.Cut(data, "\n")
	r := csv.NewReader(strings.NewReader(data))
	if !strings.Contains(header, ",") && strings.Contains(header, ";") {
		r.Comma = ';'
	}

	head, err := r.Read()
	if errors.Is(err, io.EOF) {
		return nil, []RowError{{Row: 1, Field: "file", Reason: ReasonEmpty}}
	}
	if err != nil {
		return nil, []RowError{{Row: 1, Field: "file", Reason: ReasonMalformed}}
	}
	col := map[string]int{}
	var errs []RowError
	for i, h := range head {
		name := strings.ToLower(strings.TrimSpace(h))
		if _, known := csvColumns[name]; !known {
			errs = append(errs, RowError{Row: 1, Field: h, Reason: ReasonUnknownColumn})
			continue
		}
		if _, dup := col[name]; dup {
			errs = append(errs, RowError{Row: 1, Field: name, Reason: ReasonDuplicate})
			continue
		}
		col[name] = i
	}
	for name, required := range csvColumns {
		if _, ok := col[name]; required && !ok {
			errs = append(errs, RowError{Row: 1, Field: name, Reason: ReasonMissingColumn})
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	r.FieldsPerRecord = len(head)

	var rows []ImportRow
	seen := map[string]int{}
	for n := 0; ; n++ {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		line, _ := r.FieldPos(0)
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				line = pe.StartLine
			}
			return nil, append(errs, RowError{Row: line, Field: "file", Reason: ReasonMalformed})
		}
		if n >= MaxImportRows {
			return nil, append(errs, RowError{Row: line, Field: "file", Reason: ReasonTooManyRows})
		}
		get := func(name string) string {
			if i, ok := col[name]; ok {
				return rec[i]
			}
			return ""
		}
		row, rerr := parseRow(line, get)
		if rerr != nil {
			errs = append(errs, *rerr)
			continue
		}
		k := string(row.Target.Key())
		if _, dup := seen[k]; dup {
			errs = append(errs, RowError{Row: line, Field: "value", Reason: ReasonDuplicate})
			continue
		}
		seen[k] = line
		rows = append(rows, row)
	}
	if len(rows) == 0 && len(errs) == 0 {
		errs = append(errs, RowError{Row: 2, Field: "file", Reason: ReasonEmpty})
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return rows, nil
}

func parseRow(line int, get func(string) string) (ImportRow, *RowError) {
	typ, ok := ParseType(get("type"))
	if !ok {
		reason := ReasonUnknownType
		if strings.TrimSpace(get("type")) == "" {
			reason = ReasonRequired
		}
		return ImportRow{}, &RowError{Row: line, Field: "type", Reason: reason}
	}
	in, ok := parseBool(get("in_scope"))
	if !ok {
		return ImportRow{}, &RowError{Row: line, Field: "in_scope", Reason: ReasonInvalid}
	}
	t, err := Parse(typ, get("value"), get("ports"))
	if err != nil {
		var fe *FieldError
		errors.As(err, &fe)
		return ImportRow{}, &RowError{Row: line, Field: fe.Field, Reason: fe.Reason}
	}
	notes, ok := validate.Text(get("notes"), MaxNotes)
	if !ok {
		return ImportRow{}, &RowError{Row: line, Field: "notes", Reason: ReasonInvalid}
	}
	return ImportRow{
		Row: line, Target: t, InScope: in, Notes: notes,
		Normalized: t.Value != strings.TrimSpace(get("value")),
	}, nil
}

func parseBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "y", "in", "1":
		return true, true
	case "false", "no", "n", "out", "0":
		return false, true
	default:
		return false, false
	}
}
