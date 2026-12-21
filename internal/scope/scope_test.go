package scope

import (
	"errors"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/id"
)

func TestParseNormalizes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		typ          Type
		value, ports string
		want         string
		wantPorts    string
	}{
		{TypeDomain, " Example.COM. ", "", "example.com", ""},
		{TypeDomain, "*.Example.com", "443, 80", "*.example.com", "80,443"},
		{TypeDomain, "xn--bcher-kva.example", "", "xn--bcher-kva.example", ""},
		{TypeDomain, "intranet", "", "intranet", ""},
		{TypeIP, "10.0.0.1", "", "10.0.0.1", ""},
		{TypeIP, "::ffff:10.0.0.1", "", "10.0.0.1", ""},
		{TypeIP, "2001:DB8::0:1", "", "2001:db8::1", ""},
		{TypeCIDR, "10.0.0.5/24", "", "10.0.0.0/24", ""},
		{TypeCIDR, "2001:db8::1/32", "22", "2001:db8::/32", "22"},
		{TypeCIDR, "::ffff:10.1.0.0/112", "", "10.1.0.0/16", ""},
		{TypeIPRange, "10.0.0.1 - 10.0.0.50", "", "10.0.0.1-10.0.0.50", ""},
		{TypeIPRange, "10.0.0.0-10.0.255.255", "", "10.0.0.0-10.0.255.255", ""},
		{TypeIPRange, "2001:db8::1-2001:db8::ffff:ffff", "", "2001:db8::1-2001:db8::ffff:ffff", ""},
		{TypeURL, "HTTPS://App.Example.com:443/login?x=1#top", "", "https://app.example.com/login?x=1", ""},
		{TypeURL, "http://[2001:DB8::1]:8080/", "", "http://[2001:db8::1]:8080/", ""},
		{TypeOther, "  Office Wi-Fi  ", "", "Office Wi-Fi", ""},
		{TypeIP, "10.0.0.1", "8000-8100,80,81,8050", "10.0.0.1", "80-81,8000-8100"},
	} {
		got, err := Parse(tc.typ, tc.value, tc.ports)
		if err != nil {
			t.Errorf("%s %q: %v", tc.typ, tc.value, err)
			continue
		}
		if got.Value != tc.want || got.Ports.String() != tc.wantPorts {
			t.Errorf("%s %q %q = %q %q, want %q %q", tc.typ, tc.value, tc.ports, got.Value, got.Ports, tc.want, tc.wantPorts)
		}
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()

	rlo := string(rune(0x202e))
	for _, tc := range []struct {
		typ          Type
		value, ports string
		field        string
		reason       string
	}{
		{TypeDomain, " ", "", "value", ReasonRequired},
		{TypeDomain, "exa" + rlo + "mple.com", "", "value", ReasonInvalid},
		{TypeDomain, "bücher.example", "", "value", ReasonASCIIOnly},
		{TypeDomain, "-bad.example", "", "value", ReasonInvalid},
		{TypeDomain, "under_score.example", "", "value", ReasonInvalid},
		{TypeDomain, "*.com", "", "value", ReasonInvalid},
		{TypeDomain, "a.*.example.com", "", "value", ReasonInvalid},
		{TypeDomain, "10.0.0.1", "", "value", ReasonInvalid},
		{TypeDomain, strings.Repeat("a.", 127) + "com", "", "value", ReasonInvalid},
		{TypeIP, "10.0.0.256", "", "value", ReasonInvalid},
		{TypeIP, "fe80::1%eth0", "", "value", ReasonInvalid},
		{TypeIP, "10.0.0.0/24", "", "value", ReasonInvalid},
		{TypeCIDR, "10.0.0.1", "", "value", ReasonInvalid},
		{TypeCIDR, "10.0.0.0/33", "", "value", ReasonInvalid},
		{TypeIPRange, "10.0.0.50-10.0.0.1", "", "value", ReasonInvalid},
		{TypeIPRange, "10.0.0.1-2001:db8::1", "", "value", ReasonInvalid},
		{TypeIPRange, "10.0.0.0-10.1.0.0", "", "value", ReasonRangeTooLarge},
		{TypeIPRange, "10.0.0.1", "", "value", ReasonInvalid},
		{TypeURL, "ftp://example.com/", "", "value", ReasonInvalid},
		{TypeURL, "https://user:pw@example.com/", "", "value", ReasonInvalid},
		{TypeURL, "example.com/login", "", "value", ReasonInvalid},
		{TypeURL, "https://*.example.com/", "", "value", ReasonInvalid},
		{TypeURL, "https://example.com:0/", "", "value", ReasonInvalid},
		{TypeURL, "https://example.com/", "443", "ports", ReasonPortsNotAllowed},
		{TypeOther, strings.Repeat("x", MaxFreeText+1), "", "value", ReasonTooLong},
		{TypeOther, "x", "80", "ports", ReasonPortsNotAllowed},
		{TypeIP, strings.Repeat("1", MaxValue+1), "", "value", ReasonTooLong},
		{TypeIP, "10.0.0.1", "0", "ports", ReasonInvalid},
		{TypeIP, "10.0.0.1", "65536", "ports", ReasonInvalid},
		{TypeIP, "10.0.0.1", "90-80", "ports", ReasonInvalid},
		{TypeIP, "10.0.0.1", "80,,443", "ports", ReasonInvalid},
		{TypeIP, "10.0.0.1", "+80", "ports", ReasonInvalid},
		{TypeIP, "10.0.0.1", strings.Repeat("1,", MaxPortEntries) + "1", "ports", ReasonInvalid},
		{Type("host"), "x", "", "type", ReasonUnknownType},
	} {
		_, err := Parse(tc.typ, tc.value, tc.ports)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != tc.field || fe.Reason != tc.reason {
			t.Errorf("%s %q %q: err = %v, want %s/%s", tc.typ, tc.value, tc.ports, err, tc.field, tc.reason)
		}
	}
}

func TestKeyDistinguishesTargets(t *testing.T) {
	t.Parallel()

	a, _ := Parse(TypeIP, "10.0.0.1", "")
	b, _ := Parse(TypeIP, " 10.0.0.1 ", "")
	c, _ := Parse(TypeIP, "10.0.0.1", "443")
	d, _ := Parse(TypeCIDR, "10.0.0.1/32", "")
	if string(a.Key()) != string(b.Key()) {
		t.Error("normalized equal targets have different keys")
	}
	if string(a.Key()) == string(c.Key()) || string(a.Key()) == string(d.Key()) {
		t.Error("different targets share a key")
	}
}

func TestPortSets(t *testing.T) {
	t.Parallel()

	ps := func(s string) PortSet {
		if s == "" {
			return nil
		}
		p, ok := ParsePorts(s)
		if !ok {
			t.Fatalf("ParsePorts(%q)", s)
		}
		return p
	}
	for _, tc := range []struct {
		a, b          string
		covers, meets bool
	}{
		{"", "80", true, true},
		{"80", "", false, true},
		{"80-90", "85", true, true},
		{"80,443", "443", true, true},
		{"80,443", "80-443", false, true},
		{"80", "81", false, false},
		{"1-100,200-300", "50-60,250", true, true},
	} {
		if got := ps(tc.a).Covers(ps(tc.b)); got != tc.covers {
			t.Errorf("%q covers %q = %v", tc.a, tc.b, got)
		}
		if got := ps(tc.a).Meets(ps(tc.b)); got != tc.meets {
			t.Errorf("%q meets %q = %v", tc.a, tc.b, got)
		}
	}
}

func TestWarnings(t *testing.T) {
	t.Parallel()

	entry := func(n int, typ Type, value, ports string, in bool) Entry {
		tg, err := Parse(typ, value, ports)
		if err != nil {
			t.Fatalf("%s %q: %v", typ, value, err)
		}
		return Entry{Ref: Ref{Row: n}, Target: tg, InScope: in}
	}
	for name, tc := range map[string]struct {
		in, out Entry
		want    string // "" = no warning
	}{
		"host in excluded network":   {entry(1, TypeIP, "10.0.0.5", "", true), entry(2, TypeCIDR, "10.0.0.0/24", "", false), WarnConflict},
		"excluded host in network":   {entry(1, TypeCIDR, "10.0.0.0/24", "", true), entry(2, TypeIP, "10.0.0.5", "", false), WarnExclusion},
		"partial range overlap":      {entry(1, TypeIPRange, "10.0.0.1-10.0.0.100", "", true), entry(2, TypeIPRange, "10.0.0.50-10.0.0.200", "", false), WarnExclusion},
		"disjoint networks":          {entry(1, TypeCIDR, "10.0.0.0/24", "", true), entry(2, TypeCIDR, "10.0.1.0/24", "", false), ""},
		"families never overlap":     {entry(1, TypeCIDR, "::/0", "", true), entry(2, TypeIP, "10.0.0.1", "", false), ""},
		"excluded ports only":        {entry(1, TypeIP, "10.0.0.5", "", true), entry(2, TypeIP, "10.0.0.5", "22", false), WarnExclusion},
		"in ports within excluded":   {entry(1, TypeIP, "10.0.0.5", "22", true), entry(2, TypeCIDR, "10.0.0.0/24", "", false), WarnConflict},
		"other ports excluded":       {entry(1, TypeIP, "10.0.0.5", "443", true), entry(2, TypeIP, "10.0.0.5", "22", false), ""},
		"subdomain excluded":         {entry(1, TypeDomain, "*.example.com", "", true), entry(2, TypeDomain, "admin.example.com", "", false), WarnExclusion},
		"name under excluded":        {entry(1, TypeDomain, "app.example.com", "", true), entry(2, TypeDomain, "*.example.com", "", false), WarnConflict},
		"wildcard excludes not apex": {entry(1, TypeDomain, "example.com", "", true), entry(2, TypeDomain, "*.example.com", "", false), ""},
		"url on excluded host":       {entry(1, TypeURL, "https://app.example.com/", "", true), entry(2, TypeDomain, "app.example.com", "", false), WarnConflict},
		"url on other port":          {entry(1, TypeURL, "https://app.example.com/", "", true), entry(2, TypeDomain, "app.example.com", "80", false), ""},
		"names and addresses apart":  {entry(1, TypeDomain, "example.com", "", true), entry(2, TypeIP, "10.0.0.1", "", false), ""},
		"free text never overlaps":   {entry(1, TypeOther, "x", "", true), entry(2, TypeOther, "x", "", false), ""},
	} {
		got := Warnings([]Entry{tc.in, tc.out})
		switch {
		case tc.want == "" && len(got) != 0:
			t.Errorf("%s: unexpected %+v", name, got)
		case tc.want != "" && (len(got) != 1 || got[0].Code != tc.want || got[0].InScope.Row != 1 || got[0].OutOfScope.Row != 2):
			t.Errorf("%s: got %+v, want one %s", name, got, tc.want)
		}
	}

	// Stored items are referred to by ID.
	idA, err := id.Parse("01900000-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	idB, err := id.Parse("01900000-0000-7000-8000-000000000002")
	if err != nil {
		t.Fatal(err)
	}
	a, b := entry(0, TypeIP, "10.0.0.5", "", true), entry(0, TypeIP, "10.0.0.5", "", false)
	a.Ref, b.Ref = Ref{ID: idA}, Ref{ID: idB}
	if w := Warnings([]Entry{b, a}); len(w) != 1 || w[0].InScope.ID != idA || w[0].OutOfScope.ID != idB {
		t.Errorf("warnings by ID = %+v", w)
	}
}

func TestParseCSV(t *testing.T) {
	t.Parallel()

	rows, errs := ParseCSV("\ufeffType,Value,in_scope,ports,notes\r\n" +
		"domain,*.Example.com,yes,,\"main, site\"\n" +
		"cidr,10.0.0.5/24,true,\"80, 443\",\n" +
		"ip,10.0.0.9,out,,\"multi\nline\"\n")
	if len(errs) != 0 {
		t.Fatalf("errors: %+v", errs)
	}
	if len(rows) != 3 {
		t.Fatalf("rows: %+v", rows)
	}
	if r := rows[0]; r.Row != 2 || r.Target.Value != "*.example.com" || !r.InScope || r.Notes != "main, site" || !r.Normalized {
		t.Errorf("row 2: %+v", r)
	}
	if r := rows[1]; r.Row != 3 || r.Target.Value != "10.0.0.0/24" || r.Target.Ports.String() != "80,443" || !r.Normalized {
		t.Errorf("row 3: %+v", r)
	}
	if r := rows[2]; r.Row != 4 || r.InScope || r.Notes != "multi\nline" || r.Normalized {
		t.Errorf("row 4: %+v", r)
	}

	// Semicolons when the header has no comma.
	if rows, errs := ParseCSV("value;type;in_scope\nexample.com;domain;no\n"); len(errs) != 0 || len(rows) != 1 || rows[0].InScope {
		t.Errorf("semicolon file: %+v %+v", rows, errs)
	}
}

func TestParseCSVReportsEveryRow(t *testing.T) {
	t.Parallel()

	_, errs := ParseCSV("type,value,in_scope\n" +
		"domain,example.com,yes\n" +
		"host,x,yes\n" +
		"ip,10.0.0.300,yes\n" +
		"ip,10.0.0.1,maybe\n" +
		"domain,EXAMPLE.com,no\n" +
		",x,yes\n")
	want := []RowError{
		{3, "type", ReasonUnknownType},
		{4, "value", ReasonInvalid},
		{5, "in_scope", ReasonInvalid},
		{6, "value", ReasonDuplicate},
		{7, "type", ReasonRequired},
	}
	if len(errs) != len(want) {
		t.Fatalf("errors = %+v", errs)
	}
	for i := range want {
		if errs[i] != want[i] {
			t.Errorf("error %d = %+v, want %+v", i, errs[i], want[i])
		}
	}
}

func TestParseCSVRejectsFiles(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		data   string
		reason string
	}{
		"empty":          {"", ReasonEmpty},
		"header only":    {"type,value,in_scope\n", ReasonEmpty},
		"unknown column": {"type,value,in_scope,owner\n", ReasonUnknownColumn},
		"missing column": {"type,value\n", ReasonMissingColumn},
		"double column":  {"type,value,in_scope,Type\n", ReasonDuplicate},
		"ragged row":     {"type,value,in_scope\nip,10.0.0.1\n", ReasonMalformed},
		"bad quote":      {"type,value,in_scope\nip,\"10.0.0.1,yes\n", ReasonMalformed},
		"too large":      {strings.Repeat("x", MaxImportBytes+1), ReasonTooLarge},
		"too many rows":  {"type,value,in_scope\n" + strings.Repeat("other,x,yes\n", MaxImportRows+1), ReasonTooManyRows},
	} {
		rows, errs := ParseCSV(tc.data)
		if rows != nil || len(errs) == 0 || errs[len(errs)-1].Reason != tc.reason {
			t.Errorf("%s: rows %d, errors %+v, want %s", name, len(rows), errs, tc.reason)
		}
	}
}
