package cvss

import (
	"errors"
	"strings"
	"testing"
)

func TestParseExamples(t *testing.T) {
	for _, tc := range []struct {
		in, vector, score string
		base              int
		kind              Kind
		rating            Rating
	}{
		// CVSS 3.1 specification, §7.4 and the FIRST examples document.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "9.8", 98, KindBase, RatingCritical},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "6.1", 61, KindBase, RatingMedium},
		{"CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "0.0", 0, KindBase, RatingNone},
		// Temporal and environmental groups; X is dropped.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", "8.8", 98, KindTemporal, RatingHigh},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X/MAV:L", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L", "8.4", 98, KindEnvironmental, RatingHigh},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X/CR:X", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "9.8", 98, KindBase, RatingCritical},
		// Any order is valid in 3.1; the canonical form uses specification order.
		{"  CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N \n", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "9.8", 98, KindBase, RatingCritical},
		// CVSS 4.0 specification examples.
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "9.3", 93, "CVSS-B", RatingCritical},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", "8.1", 81, "CVSS-BT", RatingHigh},
		// An exact tie (4.95) where the FIRST calculator shows 4.9 (score40.go).
		{"CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:H/SA:H", "CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:H/SA:H", "4.9", 49, "CVSS-B", RatingMedium},
		{"CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", "0.0", 0, "CVSS-B", RatingNone},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/U:Red", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/U:Red", "", 0, "CVSS-BE", ""},
	} {
		s, err := Parse(tc.in)
		if err != nil {
			t.Errorf("%q: %v", tc.in, err)
			continue
		}
		if s.Vector != tc.vector || s.Kind != tc.kind {
			t.Errorf("%q: vector %q kind %q, want %q %q", tc.in, s.Vector, s.Kind, tc.vector, tc.kind)
		}
		if tc.score != "" && (s.String() != tc.score || s.Rating != tc.rating || s.BaseTenths != tc.base) {
			t.Errorf("%q: score %s (%s, base %d), want %s (%s, base %d)", tc.in, s, s.Rating, s.BaseTenths, tc.score, tc.rating, tc.base)
		}
		// The canonical form parses to itself.
		again, err := Parse(s.Vector)
		if err != nil || again != s {
			t.Errorf("%q: canonical form does not round-trip: %+v %v", tc.in, again, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, tc := range []struct{ in, reason string }{
		{"", ReasonInvalid},
		{"9.8", ReasonInvalid},
		{"AV:N/AC:L/Au:N/C:P/I:P/A:P", ReasonUnsupportedVersion},
		{"(AV:N/AC:L/Au:N/C:P/I:P/A:P)", ReasonUnsupportedVersion},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ReasonUnsupportedVersion},
		{"CVSS:2.0/AV:N", ReasonUnsupportedVersion},
		{"cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ReasonInvalid},
		// Missing, unknown, duplicate and malformed metrics.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", ReasonInvalid},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:H", ReasonInvalid},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:Q", ReasonInvalid},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1", ReasonInvalid},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/", ReasonInvalid},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E", ReasonInvalid},
		{"CVSS:3.1/AV:N /AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ReasonInvalid},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N", ReasonInvalid},
		{"CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", ReasonInvalid},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:Z", ReasonInvalid},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:red", ReasonInvalid},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/", ReasonInvalid},
		{"CVSS:3.1/" + strings.Repeat("A", MaxVector), ReasonTooLong},
	} {
		_, err := Parse(tc.in)
		var e *Error
		if !errors.As(err, &e) || e.Reason != tc.reason {
			t.Errorf("%q: got %v, want reason %s", tc.in, err, tc.reason)
		}
	}
}

func TestRatingOf(t *testing.T) {
	for _, tc := range []struct {
		tenths int
		want   Rating
	}{
		{0, RatingNone},
		{1, RatingLow},
		{39, RatingLow},
		{40, RatingMedium},
		{69, RatingMedium},
		{70, RatingHigh},
		{89, RatingHigh},
		{90, RatingCritical},
		{100, RatingCritical},
	} {
		if got := RatingOf(tc.tenths); got != tc.want {
			t.Errorf("RatingOf(%d) = %s, want %s", tc.tenths, got, tc.want)
		}
	}
	if FormatTenths(0) != "0.0" || FormatTenths(100) != "10.0" || FormatTenths(61) != "6.1" {
		t.Error("FormatTenths")
	}
}

// FuzzParse: no panic escapes, accepted vectors are bounded, scores are in
// range and the canonical form parses to the same result.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:P/RL:O/RC:C/CR:H/MAV:L/MS:U/MC:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:U/CR:L/IR:M/AR:H/MAV:N/MSI:S/MSA:S/S:P/AU:Y/R:I/V:C/RE:H/U:Clear",
		"CVSS:4.0/", "CVSS:3.1/", "CVSS:3.1//", "CVSS:4.0/AV:", "CVSS:4.0//AV:N",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		s, err := Parse(in)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("%q: error of type %T", in, err)
			}
			return
		}
		if len(s.Vector) > MaxVector || s.Tenths < 0 || s.Tenths > 100 || s.BaseTenths < 0 || s.BaseTenths > 100 {
			t.Fatalf("%q: out of bounds: %+v", in, s)
		}
		again, err := Parse(s.Vector)
		if err != nil || again != s {
			t.Fatalf("%q: canonical %q does not round-trip: %+v %v", in, s.Vector, again, err)
		}
	})
}
