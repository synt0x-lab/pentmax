// Package lifecycle moves engagements through their states: the state machine, the preconditions that raise
// warnings, the acknowledgement protocol, the timeline and the
// purge.
//
// This file holds the pure part: states, edges and the evaluation of
// preconditions over a snapshot of facts. The service (service.go) reads
// the facts under the engagement's lock and records the outcome.
package lifecycle

import (
	"errors"
	"slices"
)

// State is the lifecycle state of an engagement.
type State string

// The states of the engagement lifecycle. The machine was complete from
// the start, before Remediation and Retest had content, so that it never
// had to change.
const (
	Draft       State = "draft"
	Scoping     State = "scoping"
	Ready       State = "ready"
	Testing     State = "testing"
	Reporting   State = "reporting"
	Delivered   State = "delivered"
	Remediation State = "remediation"
	Retest      State = "retest"
	Closed      State = "closed"
	Cancelled   State = "cancelled"
	// Purged is the tombstone; only the purge reaches it.
	Purged State = "purged"
)

// States lists every state in lifecycle order.
var States = []State{Draft, Scoping, Ready, Testing, Reporting, Delivered, Remediation, Retest, Closed, Cancelled, Purged}

// ParseState returns the state named s.
func ParseState(s string) (State, bool) {
	st := State(s)
	return st, slices.Contains(States, st)
}

// edges are the transitions, in the order the UI offers them (forward
// first). Purged is not here: it has its own operation (Service.Purge).
var edges = map[State][]State{
	Draft:     {Scoping, Cancelled},
	Scoping:   {Ready, Cancelled},
	Ready:     {Testing, Scoping, Cancelled},
	Testing:   {Reporting, Cancelled},
	Reporting: {Delivered, Testing, Cancelled},
	// Small teams may close right after delivery.
	Delivered:   {Remediation, Closed},
	Remediation: {Retest, Closed},
	Retest:      {Remediation, Closed},
}

// Next returns the states a transition from s may reach (not the purge).
func Next(s State) []State { return slices.Clone(edges[s]) }

// Allowed reports whether a transition from s to t exists.
func Allowed(s, t State) bool { return slices.Contains(edges[s], t) }

// Purgeable reports whether an engagement in s may be purged.
func Purgeable(s State) bool { return s == Closed || s == Cancelled }

// ErrFrozen means the engagement is closed or cancelled: its content
// (findings, scope, rules of engagement, files, checklists, imports,
// report versions and its own details) is read-only. Reading, downloads,
// the withdrawal of a published report version, the team and the purge
// stay possible.
var ErrFrozen = errors.New("the engagement is closed or cancelled: its content is read-only")

// Frozen reports whether the content of an engagement in s is read-only.
// A purged engagement has no content left; it counts as frozen too.
func Frozen(s State) bool { return s == Closed || s == Cancelled || s == Purged }

// Deletable reports whether an engagement in s may be deleted outright:
// only a draft, which has not been worked on yet.
func Deletable(s State) bool { return s == Draft }

// Warning codes (stable, part of the API).
const (
	WarnScopeEmpty              = "scope.empty"
	WarnTestingWindowMissing    = "testing_window.missing"
	WarnTestingWindowOutside    = "testing_window.outside"
	WarnAuthorizationMissing    = "authorization.missing"
	WarnAuthorizationExpired    = "authorization.expired"
	WarnEmergencyContactMissing = "emergency_contact.missing"
	WarnReportFinalMissing      = "report.final_missing"
	WarnReportNotPublished      = "report.not_published"
	// WarnFindingsNotFinal: findings are still drafts or in review when the
	// engagement is delivered.
	WarnFindingsNotFinal = "findings.not_final"
	// WarnRetestRequested: a retest round is requested and not started when
	// the engagement is closed; the closure declines it.
	WarnRetestRequested = "retest.requested"
	// WarnFixReported: the client reported fixes that no retest checked
	// when the engagement is closed.
	WarnFixReported = "remediation.fix_reported"
)

// Facts are what the preconditions look at, read at one instant under the
// engagement's lock.
type Facts struct {
	InScopeItems int64
	// Windows counts all testing windows; WindowsNow those containing the
	// instant of the transition.
	Windows, WindowsNow int64
	// Authorizations counts all authorizations; AuthorizationsNow those
	// valid at the instant of the transition.
	Authorizations, AuthorizationsNow int64
	Contacts                          int64
	// OpenFindings counts the findings that are not final.
	OpenFindings int64
	// FinalReport is whether a finalized report version exists.
	FinalReport bool
	// PublishedReport is whether a report version is published to the
	// client's portal.
	PublishedReport bool
	// RequestedRetests counts the retest rounds requested and not started;
	// FixReported the findings whose fix the client reported.
	RequestedRetests, FixReported int64
}

// Warnings returns the warnings raised by a transition into t, sorted.
func Warnings(t State, f Facts) []string {
	var w []string
	switch t {
	case Ready:
		if f.InScopeItems == 0 {
			w = append(w, WarnScopeEmpty)
		}
		if f.Windows == 0 {
			w = append(w, WarnTestingWindowMissing)
		}
	case Testing, Retest:
		switch {
		case f.Authorizations == 0:
			w = append(w, WarnAuthorizationMissing)
		case f.AuthorizationsNow == 0:
			w = append(w, WarnAuthorizationExpired)
		}
		switch {
		case f.Windows == 0:
			w = append(w, WarnTestingWindowMissing)
		case f.WindowsNow == 0:
			w = append(w, WarnTestingWindowOutside)
		}
		if f.Contacts == 0 {
			w = append(w, WarnEmergencyContactMissing)
		}
	case Delivered:
		switch {
		case !f.FinalReport:
			w = append(w, WarnReportFinalMissing)
		case !f.PublishedReport:
			// Only a final version can be published: one warning at a time.
			w = append(w, WarnReportNotPublished)
		}
		if f.OpenFindings > 0 {
			w = append(w, WarnFindingsNotFinal)
		}
	case Closed:
		if f.RequestedRetests > 0 {
			w = append(w, WarnRetestRequested)
		}
		if f.FixReported > 0 {
			w = append(w, WarnFixReported)
		}
	case Draft, Scoping, Reporting, Remediation, Cancelled, Purged:
	}
	slices.Sort(w)
	return w
}

// Acknowledges reports whether the acknowledged codes are exactly the raised
// warnings. Acknowledging a code that is not raised fails too: a blanket
// acknowledgement in advance is not one. Duplicates and order do
// not matter.
func Acknowledges(acknowledged, raised []string) bool {
	a := slices.Clone(acknowledged)
	slices.Sort(a)
	a = slices.Compact(a)
	return slices.Equal(a, raised)
}
