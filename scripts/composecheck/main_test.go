package main

import "testing"

func TestOpenToAll(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]bool{
		"":                             true,
		"0.0.0.0/0 ::/0":               true,
		"::/0":                         true,
		"203.0.113.0/24 0.0.0.0/0":     true,
		"203.0.113.0/24":               false,
		"203.0.113.0/24 2001:db8::/32": false,
		"private_ranges":               false,
		"10.0.0.0/8  192.168.0.0/16\t": false,
		"203.0.113.7":                  false,
	} {
		if got := openToAll(raw); got != want {
			t.Errorf("openToAll(%q) = %v, want %v", raw, got, want)
		}
	}
}
