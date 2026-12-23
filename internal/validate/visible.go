package validate

import (
	"fmt"
	"reflect"
	"strings"
)

// Visible replaces the characters that input validation refuses (control
// characters other than newline and tab, bidirectional formatting
// characters) with their code point in brackets, "[U+202E]". Validated
// input has none; data that bypassed validation (older rows, manual
// database changes) must still not hide or reorder text in a report or an export.
func Visible(s string) string {
	if !strings.ContainsFunc(s, ForbiddenInText) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if ForbiddenInText(r) {
			fmt.Fprintf(&b, "[U+%04X]", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// MakeVisible applies Visible to every string reachable from the struct that p
// points to: fields, slice elements, pointers. Reflection keeps a new field
// from being missed.
func MakeVisible(p any) { makeVisible(reflect.ValueOf(p)) }

func makeVisible(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(Visible(v.String()))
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
