package identity

import (
	"testing"
	"time"
)

func TestRecentlyAuthenticated(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 15, 9, 0, 0, 0, time.UTC)
	window := 5 * time.Minute
	tests := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"never", time.Time{}, false},
		{"just now", now, true},
		{"inside the window", now.Add(-window + time.Second), true},
		{"window boundary", now.Add(-window), false},
		{"long ago", now.Add(-time.Hour), false},
		// A timestamp from the future (clock skew, tampering) never counts.
		{"future", now.Add(time.Minute), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := Principal{State: StateFull, AuthenticatedAt: tc.at}
			if got := p.RecentlyAuthenticated(now, window); got != tc.want {
				t.Errorf("RecentlyAuthenticated = %v, want %v", got, tc.want)
			}
		})
	}
	// Only a full session counts; a token never does, whatever it carries.
	for _, state := range []SessionState{StatePartial, StateToken, ""} {
		p := Principal{State: state, AuthenticatedAt: now}
		if p.RecentlyAuthenticated(now, window) {
			t.Errorf("state %q: RecentlyAuthenticated = true", state)
		}
	}
}

func TestTokenScope(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		have, need TokenScope
		want       bool
	}{
		{TokenRead, TokenRead, true},
		{TokenRead, TokenWrite, false},
		{TokenWrite, TokenRead, true},
		{TokenWrite, TokenWrite, true},
		{"", TokenRead, false},
		{"admin", TokenRead, false},
		{TokenWrite, "", false},
	} {
		if got := c.have.Covers(c.need); got != c.want {
			t.Errorf("%q.Covers(%q) = %v, want %v", c.have, c.need, got, c.want)
		}
	}
	for _, s := range []string{"read", "write"} {
		if v, ok := ParseTokenScope(s); !ok || string(v) != s {
			t.Errorf("ParseTokenScope(%q) = %q, %v", s, v, ok)
		}
	}
	for _, s := range []string{"", "Read", "admin", "read,write"} {
		if _, ok := ParseTokenScope(s); ok {
			t.Errorf("ParseTokenScope(%q) accepted", s)
		}
	}
}

func TestNextStep(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		hasMFA, verified, mustChange bool
		want                         Step
	}{
		// The second factor comes first: before it, the password proves
		// nothing that would allow changing it.
		{hasMFA: true, verified: false, mustChange: true, want: StepMFAVerification},
		{hasMFA: true, verified: false, mustChange: false, want: StepMFAVerification},
		{hasMFA: true, verified: true, mustChange: true, want: StepPasswordChange},
		{hasMFA: true, verified: true, mustChange: false, want: StepNone},
		// Without a factor: the password change, then the set-up.
		{hasMFA: false, verified: false, mustChange: true, want: StepPasswordChange},
		{hasMFA: false, verified: false, mustChange: false, want: StepMFAEnrolment},
		{hasMFA: false, verified: true, mustChange: false, want: StepMFAEnrolment},
	} {
		if got := NextStep(c.hasMFA, c.verified, c.mustChange); got != c.want {
			t.Errorf("NextStep(%v, %v, %v) = %q, want %q", c.hasMFA, c.verified, c.mustChange, got, c.want)
		}
	}
}
