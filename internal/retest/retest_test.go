package retest

import (
	"errors"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
)

func newID(t *testing.T) id.ID {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCleanInput(t *testing.T) {
	t.Parallel()
	a, b := newID(t), newID(t)
	ids, note, err := cleanInput(Input{FindingIDs: []id.ID{b, a, b}, Note: "  Fixed.\r\n"})
	if err != nil || len(ids) != 2 || note != "Fixed." {
		t.Fatalf("cleanInput = %v %q %v", ids, note, err)
	}
	many := make([]id.ID, MaxFindings+1)
	for i := range many {
		many[i] = newID(t)
	}
	for _, c := range []struct {
		in     Input
		field  string
		reason string
	}{
		{Input{}, "finding_ids", ReasonRequired},
		{Input{FindingIDs: many}, "finding_ids", ReasonTooMany},
		{Input{FindingIDs: []id.ID{a}, Note: strings.Repeat("é", MaxNote+1)}, "note", ReasonTooLong},
		{Input{FindingIDs: []id.ID{a}, Note: "x\x00"}, "note", ReasonInvalid},
	} {
		var ie *InputError
		if _, _, err := cleanInput(c.in); !errors.As(err, &ie) || ie.Field != c.field || ie.Reason != c.reason {
			t.Errorf("cleanInput(%d ids, %.10q) = %v, want %s %s", len(c.in.FindingIDs), c.in.Note, err, c.field, c.reason)
		}
	}
	// Exactly the limits pass.
	if _, _, err := cleanInput(Input{FindingIDs: many[:MaxFindings], Note: strings.Repeat("é", MaxNote)}); err != nil {
		t.Errorf("at the limits = %v", err)
	}
}

func TestCleanTextRequired(t *testing.T) {
	t.Parallel()
	var ie *InputError
	if _, err := cleanText("reason", " \n ", 10, true); !errors.As(err, &ie) || ie.Reason != ReasonRequired {
		t.Errorf("blank required text = %v", err)
	}
	if s, err := cleanText("reason", " ok ", 10, true); err != nil || s != "ok" {
		t.Errorf("text = %q %v", s, err)
	}
}

func TestRequestable(t *testing.T) {
	t.Parallel()
	for _, st := range lifecycle.States {
		want := st == lifecycle.Delivered || st == lifecycle.Remediation || st == lifecycle.Retest
		if got := requestable(st); got != want {
			t.Errorf("requestable(%s) = %v, want %v", st, got, want)
		}
	}
}
