package main

// override records a reviewed license of a component whose license files the rules do
// not recognize, or that offers a choice. Every entry needs a reason that a reviewer
// can verify.
type override struct {
	license string
	reason  string
}

// overrides are keyed by Go module path or npm package name.
var overrides = map[string]override{}
