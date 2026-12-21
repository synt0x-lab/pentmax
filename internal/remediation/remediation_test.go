package remediation

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/lifecycle"
)

func TestWritable(t *testing.T) {
	t.Parallel()
	for st, want := range map[lifecycle.State]bool{
		lifecycle.Draft: false, lifecycle.Scoping: true, lifecycle.Testing: true, lifecycle.Reporting: true,
		lifecycle.Closed: false, lifecycle.Cancelled: false, lifecycle.Purged: false,
	} {
		if got := Writable(st); got != want {
			t.Errorf("Writable(%s) = %v, want %v", st, got, want)
		}
	}
}

// TestSettable keeps the retest statuses out of both surfaces (they come
// from retests) and open out of the portal.
func TestSettable(t *testing.T) {
	t.Parallel()
	for _, surface := range []string{SurfaceInternal, SurfacePortal} {
		for _, st := range []Status{StatusRetestPending, StatusResolved, StatusNotResolved} {
			if slices.Contains(Settable(surface), st) {
				t.Errorf("%s may set %s", surface, st)
			}
		}
	}
	if slices.Contains(Settable(SurfacePortal), StatusOpen) || !slices.Contains(Settable(SurfaceInternal), StatusOpen) {
		t.Error("only the team may reopen a finding")
	}
}

func TestClean(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		in      Input
		surface string
		from    Status
		field   string // "" when valid
		reason  string
	}{
		{"fix without a note", Input{Status: "fix_reported"}, SurfacePortal, StatusOpen, "", ""},
		{"fix with a note", Input{Status: "fix_reported", Note: "Patched."}, SurfacePortal, StatusOpen, "", ""},
		{"unknown status", Input{Status: "done"}, SurfacePortal, StatusOpen, "status", ReasonInvalid},
		{"portal reopens", Input{Status: "open", Note: "x"}, SurfacePortal, StatusFixReported, "status", ReasonNotAllowed},
		{"team reopens", Input{Status: "open"}, SurfaceInternal, StatusFixReported, "", ""},
		{"team resolves", Input{Status: "resolved"}, SurfaceInternal, StatusFixReported, "status", ReasonNotAllowed},
		{"risk without a note", Input{Status: "risk_accepted", Note: " \n "}, SurfaceInternal, StatusOpen, "note", ReasonRequired},
		{"risk with a note", Input{Status: "risk_accepted", Note: "Compensating control."}, SurfacePortal, StatusOpen, "", ""},
		{"same status without a note", Input{Status: "fix_reported"}, SurfacePortal, StatusFixReported, "note", ReasonRequired},
		{"same status with a note", Input{Status: "fix_reported", Note: "Also on staging."}, SurfacePortal, StatusFixReported, "", ""},
		{"control character", Input{Status: "fix_reported", Note: "a\x00b"}, SurfacePortal, StatusOpen, "note", ReasonInvalid},
		{"invalid UTF-8", Input{Status: "fix_reported", Note: "\xff"}, SurfacePortal, StatusOpen, "note", ReasonInvalid},
		{"longest note", Input{Status: "fix_reported", Note: strings.Repeat("é", MaxNote)}, SurfacePortal, StatusOpen, "", ""},
		{"too long", Input{Status: "fix_reported", Note: strings.Repeat("é", MaxNote+1)}, SurfacePortal, StatusOpen, "note", ReasonTooLong},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			to, _, err := clean(c.in, c.surface, c.from)
			var ie *InputError
			switch {
			case c.field == "" && err != nil:
				t.Errorf("clean = %v", err)
			case c.field == "" && string(to) != c.in.Status:
				t.Errorf("status = %s", to)
			case c.field != "" && (!errors.As(err, &ie) || ie.Field != c.field || ie.Reason != c.reason):
				t.Errorf("clean = %v, want %s %s", err, c.field, c.reason)
			}
		})
	}
}
