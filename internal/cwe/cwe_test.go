package cwe

import (
	"slices"
	"testing"
)

// TestList pins the generated list: another release of the CWE List is a
// reviewed change of the numbers here.
func TestList(t *testing.T) {
	t.Parallel()
	if Version() != "5.0" {
		t.Errorf("version = %q", Version())
	}
	all := All()
	if len(all) != 1477 {
		t.Errorf("%d entries", len(all))
	}
	counts := map[string]int{}
	for i, e := range all {
		if e.ID < 1 || e.Name == "" || i > 0 && all[i-1].ID >= e.ID {
			t.Fatalf("entry %d = %+v", i, e)
		}
		for _, w := range e.Warnings {
			counts[w]++
		}
	}
	for w, want := range map[string]int{WarnCategory: 431, WarnView: 62, WarnDiscouraged: 44, WarnUnknown: 0} {
		if counts[w] != want {
			t.Errorf("%d entries with %s, want %d", counts[w], w, want)
		}
	}
	// The caller cannot change the list.
	all[0].Name = "changed"
	if All()[0].Name == "changed" {
		t.Error("All returns the shared list")
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	for id, want := range map[int][]string{
		79:  nil,
		89:  nil,
		362: nil, // Allowed with review: no warning.
		20:  {WarnDiscouraged},
	} {
		e, ok := Lookup(id)
		if !ok || e.ID != id || !slices.Equal(e.Warnings, want) {
			t.Errorf("Lookup(%d) = %+v, %v; want warnings %v", id, e, ok, want)
		}
	}
	for id, warning := range map[int]string{
		16:   WarnCategory,
		1000: WarnView,
		92:   WarnDeprecated,
		693:  WarnDiscouraged,
	} {
		if e, ok := Lookup(id); !ok || !slices.Contains(e.Warnings, warning) {
			t.Errorf("Lookup(%d) = %+v, %v; want %s", id, e, ok, warning)
		}
	}
	for _, id := range []int{-1, 0, 99998, 99999} {
		if e, ok := Lookup(id); ok {
			t.Errorf("Lookup(%d) = %+v", id, e)
		}
	}
	// CWE 5.0 has the usual names only as alternate terms.
	if e, _ := Lookup(79); !slices.Contains(e.Terms, "XSS") {
		t.Errorf("terms of CWE-79 = %q", e.Terms)
	}
	if e := Describe(99999); e.ID != 99999 || e.Name != "" || !slices.Equal(e.Warnings, []string{WarnUnknown}) {
		t.Errorf("Describe(99999) = %+v", e)
	}
	if got := Label(79); got != "CWE-79" {
		t.Errorf("Label = %q", got)
	}
}
