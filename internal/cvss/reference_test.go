package cvss

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"

	gocvss31 "github.com/pandatix/go-cvss/31"
)

// TestReferenceVectors compares every score with the official FIRST
// calculators (testdata/reference.txt, scripts/cvssref).
func TestReferenceVectors(t *testing.T) {
	f, err := os.Open("testdata/reference.txt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	var n31, n40 int
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		vector := fields[0]
		s, err := Parse(vector)
		if err != nil {
			t.Errorf("line %d: %s rejected: %v", line, vector, err)
			continue
		}
		switch s.Version {
		case V31:
			n31++
			if len(fields) != 4 {
				t.Fatalf("line %d: want 4 fields", line)
			}
			want := [3]int{mustTenths(t, fields[1]), mustTenths(t, fields[2]), mustTenths(t, fields[3])}
			c, err := gocvss31.ParseVector(vector)
			if err != nil {
				t.Fatal(err)
			}
			got := [3]int{tenths(c.BaseScore()), tenths(c.TemporalScore()), tenths(c.EnvironmentalScore())}
			if got != want {
				t.Errorf("line %d: %s: base/temporal/environmental = %v, FIRST %v", line, vector, got, want)
			}
			wantSel := map[Kind]int{KindBase: want[0], KindTemporal: want[1], KindEnvironmental: want[2]}[s.Kind]
			if s.Tenths != wantSel || s.BaseTenths != want[0] {
				t.Errorf("line %d: %s: Parse = %d (%s, base %d), FIRST %v", line, vector, s.Tenths, s.Kind, s.BaseTenths, want)
			}
		case V40:
			n40++
			if len(fields) != 2 {
				t.Fatalf("line %d: want 2 fields", line)
			}
			if want := mustTenths(t, fields[1]); s.Tenths != want {
				t.Errorf("line %d: %s: score %s, FIRST %s", line, vector, s, fields[1])
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	// Guard against a truncated or regenerated-empty file.
	if n31 < 3000 || n40 < 2000 {
		t.Fatalf("reference set too small: %d 3.1 and %d 4.0 vectors", n31, n40)
	}
}

// TestExhaustive40 compares every CVSS 4.0 base vector and 20,000 random
// full vectors with the FIRST calculator. The file is too large to check
// in; `task cvss:exhaustive` generates it and sets PENTMAX_CVSS_ALL40.
func TestExhaustive40(t *testing.T) {
	p := os.Getenv("PENTMAX_CVSS_ALL40")
	if p == "" {
		t.Skip("PENTMAX_CVSS_ALL40 not set; run task cvss:exhaustive")
	}
	f, err := os.Open(p) //nolint:gosec // G703: a test reading the file named by the developer (task cvss:exhaustive).
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	sc := bufio.NewScanner(f)
	n, bad := 0, 0
	for sc.Scan() {
		text := sc.Text()
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		s, err := Parse(fields[0])
		if err != nil {
			t.Fatalf("%s rejected: %v", fields[0], err)
		}
		n++
		if want := mustTenths(t, fields[1]); s.Tenths != want {
			if bad++; bad <= 20 {
				t.Errorf("%s: score %s, FIRST %s", fields[0], s, fields[1])
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 124976 {
		t.Fatalf("only %d vectors", n)
	}
	t.Logf("%d vectors, %d differ", n, bad)
}

func mustTenths(t *testing.T, s string) int {
	t.Helper()
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		t.Fatal(err)
	}
	return tenths(f)
}
