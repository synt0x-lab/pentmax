// Package cvss parses and scores CVSS 3.1 and 4.0 vectors. It wraps github.com/pandatix/go-cvss behind a small surface:
// one function that accepts a vector string and returns its canonical form,
// its score and its qualitative rating, so the library can be replaced
// without touching callers. CVSS 4.0 scores come from a port of the FIRST
// calculator (score40.go), because go-cvss differs from it at exact ties.
// All scores are checked against the official FIRST calculators on a
// reference set (testdata/reference.txt).
package cvss

import (
	"errors"
	"fmt"
	"math"
	"strings"

	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// MaxVector is the longest vector accepted, in bytes. The longest valid
// 3.1 vector has 141 bytes, the longest 4.0 vector 199.
const MaxVector = 256

// Version is a supported CVSS version.
type Version string

// The supported versions.
const (
	V31 Version = "3.1"
	V40 Version = "4.0"
)

// Versions lists the supported versions.
var Versions = []Version{V31, V40}

// Rating is the qualitative severity rating of a score (CVSS 3.1 §5,
// CVSS 4.0 §6). Both versions use the same bands.
type Rating string

// The ratings, from lowest to highest.
const (
	RatingNone     Rating = "none"
	RatingLow      Rating = "low"
	RatingMedium   Rating = "medium"
	RatingHigh     Rating = "high"
	RatingCritical Rating = "critical"
)

// Rejection reasons (stable, part of the API as field error reasons).
const (
	ReasonTooLong            = "too_long"
	ReasonUnsupportedVersion = "unsupported_version"
	ReasonInvalid            = "invalid"
)

// Error rejects a vector. Reason is one of the Reason* constants; the
// wrapped error carries the library's detail for logs, never for clients.
type Error struct {
	Reason string
	err    error
}

func (e *Error) Error() string {
	if e.err == nil {
		return "cvss: " + e.Reason
	}
	return "cvss: " + e.Reason + ": " + e.err.Error()
}

func (e *Error) Unwrap() error { return e.err }

// Kind names which score a vector yields.
//
// For 3.1 it is "base", "temporal" or "environmental": the most specific
// metric group the vector defines (a metric set to X does not count). For
// 4.0 it is the nomenclature of the specification (§1.3): "CVSS-B",
// "CVSS-BT", "CVSS-BE" or "CVSS-BTE"; 4.0 has a single score.
type Kind string

// The 3.1 kinds.
const (
	KindBase          Kind = "base"
	KindTemporal      Kind = "temporal"
	KindEnvironmental Kind = "environmental"
)

// Score is a scored vector.
type Score struct {
	Version Version
	// Vector is the canonical vector: metrics in specification order,
	// metrics set to X left out.
	Vector string
	// Tenths is the score times ten, 0..100, so it is exact (DECIMAL(3,1)).
	Tenths int
	// BaseTenths is the base score times ten. For 4.0 it equals Tenths: the
	// specification defines one score per vector.
	BaseTenths int
	Kind       Kind
	Rating     Rating
}

// String formats the score with one decimal ("9.8").
func (s Score) String() string { return FormatTenths(s.Tenths) }

// FormatTenths formats a score kept in tenths ("98" → "9.8").
func FormatTenths(t int) string { return fmt.Sprintf("%d.%d", t/10, t%10) }

// Parse validates a vector and scores it. Surrounding white space is
// removed; anything else that does not follow the specification is
// rejected with an *Error.
func Parse(vector string) (s Score, err error) {
	vector = strings.TrimSpace(vector)
	if len(vector) > MaxVector {
		return Score{}, &Error{Reason: ReasonTooLong}
	}
	// The library is fuzzed upstream and here, but a panic on a
	// client-supplied string must not take a request down with it.
	defer func() {
		if r := recover(); r != nil {
			s, err = Score{}, &Error{Reason: ReasonInvalid, err: fmt.Errorf("panic: %v", r)}
		}
	}()
	switch {
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		return parse31(vector)
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		return parse40(vector)
	case strings.HasPrefix(vector, "CVSS:"), strings.HasPrefix(vector, "AV:"), strings.HasPrefix(vector, "(AV:"):
		// CVSS 2.0 vectors have no prefix; 3.0 and unknown versions have one.
		return Score{}, &Error{Reason: ReasonUnsupportedVersion}
	default:
		return Score{}, &Error{Reason: ReasonInvalid}
	}
}

func parse31(vector string) (Score, error) {
	c, err := gocvss31.ParseVector(vector)
	if err != nil {
		return Score{}, &Error{Reason: ReasonInvalid, err: err}
	}
	canonical := c.Vector()
	base := c.BaseScore()
	score, kind := base, KindBase
	switch {
	case defines(c, "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"):
		score, kind = c.EnvironmentalScore(), KindEnvironmental
	case defines(c, "E", "RL", "RC"):
		score, kind = c.TemporalScore(), KindTemporal
	}
	return scored(V31, canonical, score, base, kind)
}

// defines reports whether a 3.1 vector sets any of the metrics to a value
// other than X.
func defines(c *gocvss31.CVSS31, metrics ...string) bool {
	for _, m := range metrics {
		if v, err := c.Get(m); err == nil && v != "X" {
			return true
		}
	}
	return false
}

func parse40(vector string) (Score, error) {
	c, err := gocvss40.ParseVector(vector)
	if err != nil {
		return Score{}, &Error{Reason: ReasonInvalid, err: err}
	}
	// go-cvss validates and canonicalizes; the score follows the FIRST
	// calculator exactly (score40.go).
	score := score40(func(metric string) string {
		v, err := c.Get(metric)
		if err != nil {
			return "X"
		}
		return v
	})
	return scored(V40, c.Vector(), score, score, Kind(c.Nomenclature()))
}

func scored(v Version, canonical string, score, base float64, kind Kind) (Score, error) {
	t, b := tenths(score), tenths(base)
	if t < 0 || t > 100 || b < 0 || b > 100 {
		return Score{}, &Error{Reason: ReasonInvalid, err: errors.New("score out of range")}
	}
	return Score{Version: v, Vector: canonical, Tenths: t, BaseTenths: b, Kind: kind, Rating: RatingOf(t)}, nil
}

// tenths turns a score that the library already rounded to one decimal
// into an exact integer. Rounding to nearest only removes binary
// representation error (9.799999 → 98); it does not round the score.
func tenths(f float64) int {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return -1
	}
	return int(math.Round(f * 10))
}

// RatingOf returns the qualitative rating of a score in tenths: 0.0 none,
// 0.1–3.9 low, 4.0–6.9 medium, 7.0–8.9 high, 9.0–10.0 critical.
func RatingOf(t int) Rating {
	switch {
	case t >= 90:
		return RatingCritical
	case t >= 70:
		return RatingHigh
	case t >= 40:
		return RatingMedium
	case t >= 1:
		return RatingLow
	default:
		return RatingNone
	}
}
