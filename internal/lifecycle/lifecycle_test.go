package lifecycle

import (
	"slices"
	"testing"
)

func TestEdges(t *testing.T) {
	t.Parallel()

	// The lifecycle state machine, with the back edge Ready → Scoping and the
	// shortcut Delivered → Closed.
	want := map[State][]State{
		Draft:       {Scoping, Cancelled},
		Scoping:     {Ready, Cancelled},
		Ready:       {Testing, Scoping, Cancelled},
		Testing:     {Reporting, Cancelled},
		Reporting:   {Delivered, Testing, Cancelled},
		Delivered:   {Remediation, Closed},
		Remediation: {Retest, Closed},
		Retest:      {Remediation, Closed},
		Closed:      nil,
		Cancelled:   nil,
		Purged:      nil,
	}
	for _, s := range States {
		if got := Next(s); !slices.Equal(got, want[s]) {
			t.Errorf("Next(%s) = %v, want %v", s, got, want[s])
		}
		for _, to := range States {
			if Allowed(s, to) != slices.Contains(want[s], to) {
				t.Errorf("Allowed(%s, %s) = %v", s, to, Allowed(s, to))
			}
		}
	}
	// Cancelling is possible before delivery only; nothing reaches Purged or
	// Draft by a transition.
	for _, s := range States {
		before := slices.Index(States, s) < slices.Index(States, Delivered)
		if Allowed(s, Cancelled) != before {
			t.Errorf("Allowed(%s, cancelled) = %v", s, Allowed(s, Cancelled))
		}
		if Allowed(s, Purged) || Allowed(s, Draft) {
			t.Errorf("%s reaches purged or draft by a transition", s)
		}
	}
	// Next returns a copy.
	n := Next(Draft)
	n[0] = Closed
	if Next(Draft)[0] != Scoping {
		t.Error("Next exposes the edge table")
	}
}

func TestPurgeableDeletableFrozen(t *testing.T) {
	t.Parallel()
	for _, s := range States {
		// Every state a purge may start from is frozen: nothing changes the
		// content between closure and purge.
		if got, want := Frozen(s), Purgeable(s) || s == Purged; got != want {
			t.Errorf("Frozen(%s) = %v", s, got)
		}
		if got, want := Purgeable(s), s == Closed || s == Cancelled; got != want {
			t.Errorf("Purgeable(%s) = %v", s, got)
		}
		if got, want := Deletable(s), s == Draft; got != want {
			t.Errorf("Deletable(%s) = %v", s, got)
		}
	}
}

func TestParseState(t *testing.T) {
	t.Parallel()
	if s, ok := ParseState("retest"); !ok || s != Retest {
		t.Errorf("ParseState(retest) = %s, %v", s, ok)
	}
	for _, bad := range []string{"", "Testing", "active", "purged "} {
		if _, ok := ParseState(bad); ok {
			t.Errorf("ParseState(%q) accepted", bad)
		}
	}
}

func TestWarnings(t *testing.T) {
	t.Parallel()

	ready := Facts{InScopeItems: 3, Windows: 2, WindowsNow: 1, Authorizations: 1, AuthorizationsNow: 1, Contacts: 1}
	tests := []struct {
		name string
		to   State
		f    Facts
		want []string
	}{
		{"ready, all set", Ready, ready, nil},
		{"ready, nothing", Ready, Facts{}, []string{WarnScopeEmpty, WarnTestingWindowMissing}},
		{"ready ignores the clock", Ready, Facts{InScopeItems: 1, Windows: 1}, nil},
		{"testing, all set", Testing, ready, nil},
		{"testing, nothing", Testing, Facts{}, []string{WarnAuthorizationMissing, WarnEmergencyContactMissing, WarnTestingWindowMissing}},
		{
			"testing, expired and outside", Testing,
			Facts{Windows: 1, Authorizations: 2, Contacts: 1},
			[]string{WarnAuthorizationExpired, WarnTestingWindowOutside},
		},
		{"retest like testing", Retest, Facts{Windows: 1, WindowsNow: 1, Authorizations: 1, AuthorizationsNow: 1}, []string{WarnEmergencyContactMissing}},
		{"testing does not need scope", Testing, Facts{Windows: 1, WindowsNow: 1, Authorizations: 1, AuthorizationsNow: 1, Contacts: 1}, nil},
		{"delivered without report", Delivered, ready, []string{WarnReportFinalMissing}},
		{"delivered with published report", Delivered, Facts{FinalReport: true, PublishedReport: true}, nil},
		{"delivered with unpublished report", Delivered, Facts{FinalReport: true}, []string{WarnReportNotPublished}},
		{"delivered with open findings", Delivered, Facts{FinalReport: true, PublishedReport: true, OpenFindings: 2}, []string{WarnFindingsNotFinal}},
		{"delivered with neither", Delivered, Facts{OpenFindings: 1}, []string{WarnFindingsNotFinal, WarnReportFinalMissing}},
		{"scoping has none", Scoping, Facts{}, nil},
		{"cancelled has none", Cancelled, Facts{}, nil},
		{"closed has none", Closed, Facts{}, nil},
		{"closed with a requested retest", Closed, Facts{RequestedRetests: 1}, []string{WarnRetestRequested}},
		{"closed with reported fixes", Closed, Facts{RequestedRetests: 1, FixReported: 3}, []string{WarnFixReported, WarnRetestRequested}},
		{"cancelled ignores retests", Cancelled, Facts{RequestedRetests: 1, FixReported: 1}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Warnings(tt.to, tt.f)
			if !slices.Equal(got, tt.want) {
				t.Errorf("Warnings = %v, want %v", got, tt.want)
			}
			if !slices.IsSorted(got) {
				t.Errorf("Warnings not sorted: %v", got)
			}
		})
	}
}

func TestAcknowledges(t *testing.T) {
	t.Parallel()

	raised := []string{WarnAuthorizationMissing, WarnTestingWindowOutside}
	tests := []struct {
		name string
		ack  []string
		want bool
	}{
		{"exact", []string{WarnAuthorizationMissing, WarnTestingWindowOutside}, true},
		{"any order, duplicates", []string{WarnTestingWindowOutside, WarnAuthorizationMissing, WarnTestingWindowOutside}, true},
		{"one missing", []string{WarnAuthorizationMissing}, false},
		{"none", nil, false},
		{"blanket extra code", []string{WarnAuthorizationMissing, WarnTestingWindowOutside, WarnScopeEmpty}, false},
	}
	for _, tt := range tests {
		if got := Acknowledges(tt.ack, raised); got != tt.want {
			t.Errorf("%s: Acknowledges = %v, want %v", tt.name, got, tt.want)
		}
	}
	if !Acknowledges(nil, nil) || !Acknowledges([]string{}, nil) {
		t.Error("nothing raised, nothing acknowledged must pass")
	}
	if Acknowledges([]string{WarnScopeEmpty}, nil) {
		t.Error("acknowledging a code that is not raised must fail")
	}
}
