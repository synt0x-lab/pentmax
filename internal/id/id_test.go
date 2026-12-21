package id

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func mustNew(t *testing.T) ID {
	t.Helper()
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNewVersionAndVariant(t *testing.T) {
	t.Parallel()

	v := mustNew(t)
	if got := v[6] >> 4; got != 7 {
		t.Errorf("version nibble = %d, want 7", got)
	}
	if got := v[8] >> 6; got != 0b10 {
		t.Errorf("variant bits = %02b, want 10", got)
	}
	if v.IsZero() {
		t.Error("New() returned the zero value")
	}
}

func TestNewIsMonotonicAndUnique(t *testing.T) {
	t.Parallel()

	const n = 10000
	seen := make(map[ID]struct{}, n)
	prev := mustNew(t)
	for range n {
		cur := mustNew(t)
		if bytes.Compare(cur[:], prev[:]) <= 0 {
			t.Fatalf("identifiers not strictly increasing: %s then %s", prev, cur)
		}
		if _, dup := seen[cur]; dup {
			t.Fatalf("duplicate identifier %s", cur)
		}
		seen[cur] = struct{}{}
		prev = cur
	}
}

func TestTime(t *testing.T) {
	t.Parallel()

	before := time.Now().Truncate(time.Millisecond)
	v := mustNew(t)
	after := time.Now()
	if got := v.Time(); got.Before(before) || got.After(after) {
		t.Errorf("Time() = %s, want between %s and %s", got, before, after)
	}
	if v.Time().Location() != time.UTC {
		t.Error("Time() must be UTC")
	}
}

func TestParseRoundTrip(t *testing.T) {
	t.Parallel()

	v := mustNew(t)
	s := v.String()
	if len(s) != canonicalLen || s != strings.ToLower(s) {
		t.Fatalf("String() = %q, want canonical lower-case form", s)
	}
	for _, in := range []string{s, strings.ToUpper(s)} {
		got, err := Parse(in)
		if err != nil || got != v {
			t.Errorf("Parse(%q) = %s, %v; want %s", in, got, err, v)
		}
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()

	s := mustNew(t).String()
	tests := map[string]string{
		"empty":           "",
		"urn form":        "urn:uuid:" + s,
		"braced":          "{" + s + "}",
		"no hyphens":      strings.ReplaceAll(s, "-", ""),
		"version 4":       "0190a5e4-7b1c-4d2e-8f3a-123456789abc",
		"nil uuid":        "00000000-0000-0000-0000-000000000000",
		"wrong variant":   "0190a5e4-7b1c-7d2e-cf3a-123456789abc",
		"non-hex":         "0190a5e4-7b1c-7d2e-8f3a-12345678zzzz",
		"sql injection":   "' OR 1=1 -- aaaaaaaaaaaaaaaaaaaaaaaa",
		"trailing space":  s[:35] + " ",
		"misplaced dash":  "0190a5e47-b1c-7d2e-8f3a-123456789abc",
		"one char longer": s + "0",
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse(in); !errors.Is(err, ErrInvalid) {
				t.Errorf("Parse(%q) error = %v, want ErrInvalid", in, err)
			}
		})
	}
}

func TestSQLRoundTrip(t *testing.T) {
	t.Parallel()

	v := mustNew(t)
	dv, err := v.Value()
	if err != nil {
		t.Fatal(err)
	}
	b, ok := dv.([]byte)
	if !ok || len(b) != 16 {
		t.Fatalf("Value() = %T(%v), want 16 bytes", dv, dv)
	}

	var got ID
	if err := got.Scan(b); err != nil || got != v {
		t.Errorf("Scan(Value()) = %s, %v; want %s", got, err, v)
	}
}

func TestValueRejectsZero(t *testing.T) {
	t.Parallel()

	if _, err := (ID{}).Value(); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero Value() error = %v, want ErrInvalid", err)
	}
	if _, err := (ID{}).MarshalText(); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero MarshalText() error = %v, want ErrInvalid", err)
	}
}

func TestScanRejects(t *testing.T) {
	t.Parallel()

	v4 := []byte{0x01, 0x90, 0xa5, 0xe4, 0x7b, 0x1c, 0x4d, 0x2e, 0x8f, 0x3a, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}
	tests := map[string]any{
		"nil":      nil,
		"string":   mustNew(t).String(),
		"15 bytes": make([]byte, 15),
		"17 bytes": make([]byte, 17),
		"version4": v4,
		"zero":     make([]byte, 16),
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got ID
			if err := got.Scan(src); !errors.Is(err, ErrInvalid) {
				t.Errorf("Scan(%v) error = %v, want ErrInvalid", src, err)
			}
		})
	}
}

func TestJSON(t *testing.T) {
	t.Parallel()

	type doc struct {
		ID ID `json:"id"`
	}
	v := mustNew(t)
	b, err := json.Marshal(doc{ID: v})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"id":"` + v.String() + `"}`; string(b) != want {
		t.Errorf("Marshal = %s, want %s", b, want)
	}

	var got doc
	if err := json.Unmarshal(b, &got); err != nil || got.ID != v {
		t.Errorf("Unmarshal = %s, %v; want %s", got.ID, err, v)
	}
	if err := json.Unmarshal([]byte(`{"id":"not-an-id"}`), &got); err == nil {
		t.Error("Unmarshal accepted an invalid identifier")
	}
}
