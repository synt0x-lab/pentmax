package scope

import "testing"

func mustTarget(t *testing.T, typ Type, value, ports string) Target {
	t.Helper()
	tg, err := Parse(typ, value, ports)
	if err != nil {
		t.Fatalf("Parse(%s, %q, %q): %v", typ, value, ports, err)
	}
	return tg
}

func TestCoverage(t *testing.T) {
	t.Parallel()

	items := []Entry{
		{Target: mustTarget(t, TypeDomain, "*.example.com", ""), InScope: true},
		{Target: mustTarget(t, TypeDomain, "admin.example.com", ""), InScope: false},
		{Target: mustTarget(t, TypeCIDR, "10.0.0.0/24", ""), InScope: true},
		{Target: mustTarget(t, TypeIP, "10.0.0.99", ""), InScope: false},
		{Target: mustTarget(t, TypeDomain, "shop.example.org", "443"), InScope: true},
		{Target: mustTarget(t, TypeDomain, "shop.example.org", "22"), InScope: false},
		{Target: mustTarget(t, TypeMobileApp, "com.example.app", ""), InScope: true},
	}
	tests := []struct {
		typ          Type
		value, ports string
		want         string
	}{
		{TypeDomain, "app.example.com", "", CoverageIn},
		{TypeURL, "https://app.example.com/login?x=1", "", CoverageIn},
		{TypeDomain, "example.com", "", CoverageNone}, // *. does not cover the apex
		{TypeDomain, "admin.example.com", "", CoverageOut},
		{TypeURL, "https://admin.example.com/", "", CoverageOut},
		{TypeIP, "10.0.0.5", "", CoverageIn},
		{TypeIP, "10.0.0.99", "", CoverageOut},
		{TypeCIDR, "10.0.0.0/25", "", CoverageOut}, // contains an excluded host
		{TypeIP, "10.0.1.5", "", CoverageNone},
		{TypeIP, "10.0.0.5", "8080", CoverageIn},
		// A host named without ports: the excluded port touches it.
		{TypeDomain, "shop.example.org", "", CoverageOut},
		{TypeDomain, "shop.example.org", "443", CoverageIn},
		{TypeURL, "https://shop.example.org/cart", "", CoverageIn},
		{TypeDomain, "shop.example.org", "8443", CoverageNone},
		{TypeMobileApp, "com.example.app", "", CoverageIn},
		{TypeMobileApp, "com.example.other", "", CoverageNone},
		{TypeOther, "com.example.app", "", CoverageNone}, // free text matches type and value
	}
	for _, tt := range tests {
		got := Coverage(mustTarget(t, tt.typ, tt.value, tt.ports), items)
		if got != tt.want {
			t.Errorf("Coverage(%s %s %s) = %s, want %s", tt.typ, tt.value, tt.ports, got, tt.want)
		}
	}
	if got := Coverage(mustTarget(t, TypeIP, "10.0.0.5", ""), nil); got != CoverageNone {
		t.Errorf("empty scope: %s", got)
	}
}
