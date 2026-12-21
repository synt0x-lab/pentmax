//go:build race

package auth

// raceEnabled reports whether the tests run with the race detector, which
// slows every sign-in several times over and makes timing comparisons
// meaningless.
const raceEnabled = true
