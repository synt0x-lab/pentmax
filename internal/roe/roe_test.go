package roe

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)

func ptr(t time.Time) *time.Time { return &t }

func wantField(t *testing.T, err error, field, reason string) {
	t.Helper()
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != field || fe.Reason != reason {
		t.Errorf("error = %v, want %s/%s", err, field, reason)
	}
}

func TestNormalizeAuthorization(t *testing.T) {
	t.Parallel()

	s := &Service{now: func() time.Time { return testNow }}
	valid := func() AuthorizationInput {
		return AuthorizationInput{
			Type: "verbal", GrantedBy: "  Jane Doe, CISO ", GrantedAt: time.Date(2026, 11, 10, 9, 30, 15, 999, time.FixedZone("CET", 3600)),
			Notes: "Phone call:\r\nall of *.example.com",
		}
	}
	v, err := s.normalizeAuthorization(valid())
	if err != nil {
		t.Fatal(err)
	}
	if v.grantedBy != "Jane Doe, CISO" || v.notes != "Phone call:\nall of *.example.com" {
		t.Errorf("normalized = %+v", v)
	}
	if want := time.Date(2026, 11, 10, 8, 30, 15, 0, time.UTC); !v.grantedAt.Equal(want) || v.grantedAt.Location() != time.UTC {
		t.Errorf("granted_at = %v, want %v in UTC to the second", v.grantedAt, want)
	}

	tests := []struct {
		name          string
		change        func(*AuthorizationInput)
		field, reason string
	}{
		{"unknown type", func(in *AuthorizationInput) { in.Type = "telepathy" }, "type", ReasonUnknownType},
		{"empty type", func(in *AuthorizationInput) { in.Type = "" }, "type", ReasonUnknownType},
		{"no grantor", func(in *AuthorizationInput) { in.GrantedBy = "  " }, "granted_by", ReasonRequired},
		{"grantor with line break", func(in *AuthorizationInput) { in.GrantedBy = "a\nb" }, "granted_by", ReasonInvalid},
		{"grantor too long", func(in *AuthorizationInput) { in.GrantedBy = strings.Repeat("x", MaxGrantedBy+1) }, "granted_by", ReasonInvalid},
		{"no grant time", func(in *AuthorizationInput) { in.GrantedAt = time.Time{} }, "granted_at", ReasonRequired},
		{"typo year", func(in *AuthorizationInput) { in.GrantedAt = time.Date(1026, 1, 1, 0, 0, 0, 0, time.UTC) }, "granted_at", ReasonOutOfRange},
		{"granted next week", func(in *AuthorizationInput) { in.GrantedAt = testNow.Add(7 * 24 * time.Hour) }, "granted_at", ReasonFuture},
		{"validity out of range", func(in *AuthorizationInput) { in.ValidUntil = ptr(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)) }, "valid_until", ReasonOutOfRange},
		{"validity reversed", func(in *AuthorizationInput) {
			in.ValidFrom, in.ValidUntil = ptr(testNow), ptr(testNow.Add(-time.Hour))
		}, "valid_until", ReasonOrder},
		{"empty validity", func(in *AuthorizationInput) { in.ValidFrom, in.ValidUntil = ptr(testNow), ptr(testNow) }, "valid_until", ReasonOrder},
		{"bidi in notes", func(in *AuthorizationInput) { in.Notes = "ok" + string(rune(0x202e)) }, "notes", ReasonInvalid},
	}
	for _, tt := range tests {
		in := valid()
		tt.change(&in)
		_, err := s.normalizeAuthorization(in)
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			wantField(t, err, tt.field, tt.reason)
		})
	}

	// Granted later today in another time zone is fine (clock skew).
	in := valid()
	in.GrantedAt = testNow.Add(3 * time.Hour)
	if _, err := s.normalizeAuthorization(in); err != nil {
		t.Errorf("granted 3 hours ahead: %v", err)
	}
	// Open validity on either side.
	in = valid()
	in.ValidFrom = ptr(testNow)
	if v, err := s.normalizeAuthorization(in); err != nil || v.validUntil != nil {
		t.Errorf("open-ended validity: %+v, %v", v, err)
	}
}

func TestNormalizeWindow(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	if v, err := normalizeWindow(WindowInput{StartsAt: start, EndsAt: start.Add(MaxWindow), Notes: " night "}); err != nil || v.Notes != "night" {
		t.Errorf("366-day window: %+v, %v", v, err)
	}
	tests := []struct {
		name          string
		in            WindowInput
		field, reason string
	}{
		{"no start", WindowInput{EndsAt: start}, "starts_at", ReasonRequired},
		{"no end", WindowInput{StartsAt: start}, "ends_at", ReasonRequired},
		{"reversed", WindowInput{StartsAt: start, EndsAt: start.Add(-time.Minute)}, "ends_at", ReasonOrder},
		{"empty", WindowInput{StartsAt: start, EndsAt: start.Add(time.Millisecond)}, "ends_at", ReasonOrder},
		{"too long", WindowInput{StartsAt: start, EndsAt: start.Add(MaxWindow + time.Second)}, "ends_at", ReasonTooLong},
		{"typo year", WindowInput{StartsAt: start, EndsAt: time.Date(20260, 1, 1, 0, 0, 0, 0, time.UTC)}, "ends_at", ReasonOutOfRange},
		{"notes too long", WindowInput{StartsAt: start, EndsAt: start.Add(time.Hour), Notes: strings.Repeat("n", MaxWindowNotes+1)}, "notes", ReasonInvalid},
	}
	for _, tt := range tests {
		_, err := normalizeWindow(tt.in)
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			wantField(t, err, tt.field, tt.reason)
		})
	}
}

func TestWindowContainsIsHalfOpen(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	w := Window{StartsAt: start, EndsAt: start.Add(time.Hour)}
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{start.Add(-time.Second), false}, {start, true}, {start.Add(59 * time.Minute), true}, {start.Add(time.Hour), false},
	} {
		if got := w.Contains(tc.at); got != tc.want {
			t.Errorf("Contains(%v) = %v, want %v", tc.at, got, tc.want)
		}
	}
}

func TestNormalizeContact(t *testing.T) {
	t.Parallel()

	v, err := normalizeContact(ContactInput{Name: " SOC ", Role: "Client SOC on call", Email: " SOC@Example.TEST "})
	if err != nil || v.Name != "SOC" || v.Email != "soc@example.test" || v.Phone != "" {
		t.Errorf("normalized = %+v, %v", v, err)
	}
	if _, err := normalizeContact(ContactInput{Name: "Ops", Phone: "+36 1 234 5678 ext. 12"}); err != nil {
		t.Errorf("phone only: %v", err)
	}
	tests := []struct {
		name          string
		in            ContactInput
		field, reason string
	}{
		{"no name", ContactInput{Phone: "112"}, "name", ReasonRequired},
		{"unreachable", ContactInput{Name: "Ghost"}, "phone", ReasonUnreachable},
		{"unreachable with blanks", ContactInput{Name: "Ghost", Phone: " ", Email: " "}, "phone", ReasonUnreachable},
		{"bad phone", ContactInput{Name: "X", Phone: "call <me>"}, "phone", ReasonInvalid},
		{"bad e-mail", ContactInput{Name: "X", Email: "not an address"}, "email", ReasonInvalid},
		{"role with line break", ContactInput{Name: "X", Phone: "1", Role: "a\nb"}, "role", ReasonInvalid},
	}
	for _, tt := range tests {
		_, err := normalizeContact(tt.in)
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			wantField(t, err, tt.field, tt.reason)
		})
	}
}
