package audit

import (
	"strings"
	"testing"
)

func TestDetailMAC(t *testing.T) {
	t.Parallel()

	old := []byte(strings.Repeat("o", 32))
	cur := []byte(strings.Repeat("c", 32))
	k, err := NewKeyring(old, cur)
	if err != nil {
		t.Fatal(err)
	}
	kid, mac := k.DetailMAC("timeline.reason", []byte("client said go"))
	if kid != KeyID(cur) || len(mac) != 64 {
		t.Fatalf("DetailMAC = %s, %s", kid, mac)
	}
	if !k.CheckDetailMAC(kid, "timeline.reason", []byte("client said go"), mac) {
		t.Error("the MAC does not check")
	}
	for name, ok := range map[string]bool{
		"other value":   k.CheckDetailMAC(kid, "timeline.reason", []byte("client said no"), mac),
		"other purpose": k.CheckDetailMAC(kid, "other", []byte("client said go"), mac),
		"other key":     k.CheckDetailMAC(KeyID(old), "timeline.reason", []byte("client said go"), mac),
		"unknown key":   k.CheckDetailMAC("0000000000000000", "timeline.reason", []byte("client said go"), mac),
		"not hex":       k.CheckDetailMAC(kid, "timeline.reason", []byte("client said go"), "zz"),
	} {
		if ok {
			t.Errorf("%s: the MAC checks", name)
		}
	}
	// A rotated keyring still checks MACs of the old key.
	rotated, err := NewKeyring(cur, []byte(strings.Repeat("n", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if !rotated.CheckDetailMAC(kid, "timeline.reason", []byte("client said go"), mac) {
		t.Error("the MAC does not check after rotation")
	}
	// Purpose and value are separated: "a"+"bc" is not "ab"+"c".
	_, m1 := k.DetailMAC("a", []byte("bc"))
	_, m2 := k.DetailMAC("ab", []byte("c"))
	if m1 == m2 {
		t.Error("purpose and value are not separated")
	}
}
