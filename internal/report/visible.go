package report

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/validate"
)

// visible replaces the characters that input validation refuses (control
// characters other than newline and tab, bidirectional formatting
// characters) with their code point in brackets, "[U+202E]". Validated
// input has none; data that bypassed validation (older rows, manual
// database changes) must still not hide or reorder text in a report.
func visible(s string) string {
	if !strings.ContainsFunc(s, validate.ForbiddenInText) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if validate.ForbiddenInText(r) {
			fmt.Fprintf(&b, "[U+%04X]", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// makeVisible applies visible to every string reachable from v (a pointer
// to report data): fields, slice elements, pointers. Reflection keeps a new
// field from being missed.
func makeVisible(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(visible(v.String()))
		}
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			makeVisible(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				makeVisible(v.Field(i))
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			makeVisible(v.Index(i))
		}
	default:
		// Numbers and booleans carry no text.
	}
}
