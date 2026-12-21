//go:build !race

package auth

// raceEnabled reports whether the tests run with the race detector (see
// race_on_test.go).
const raceEnabled = false
