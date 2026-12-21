// This file is a port of cvss_score.js of the FIRST CVSS v4.0 calculator
// (github.com/FIRSTdotorg/cvss-v4-calculator).
//
// Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause
// The license text is in internal/cvss/LICENSE.FIRST.

package cvss

import (
	"math"
	"strconv"
	"strings"
)

// score40 computes a CVSS 4.0 score exactly as the FIRST calculator does
// (cvss_score.js at the commit named in first40_tables.go), including its
// floating-point arithmetic.
//
// Why a port: the FIRST calculator measures severity distances in steps of
// 0.1 as floating-point numbers. At exact ties (x.x5) its result can land
// just below the tie (4.9499999…) and round down, where an exact
// computation rounds up. go-cvss computes exactly and so differs from the
// official calculator by 0.1 on 72 of the 104,976 base vectors. Reports
// must show what the official calculator shows, so pentmax uses go-cvss to
// parse and canonicalize a vector and this port to score it. Every
// operation below keeps the order of the JavaScript original, because
// floating-point addition is not associative.
//
// get returns a metric's value as written in the vector, "X" for an
// undefined optional metric.
func score40(get func(metric string) string) float64 {
	// m: the effective value of a metric (cvss_score.js m()).
	m := func(metric string) string {
		v := get(metric)
		switch metric {
		case "E":
			if v == "X" {
				return "A"
			}
		case "CR", "IR", "AR":
			if v == "X" {
				return "H"
			}
		}
		if mod, ok := modifiable[metric]; ok {
			if mv := get(mod); mv != "X" {
				return mv
			}
		}
		return v
	}

	if m("VC") == "N" && m("VI") == "N" && m("VA") == "N" && m("SC") == "N" && m("SI") == "N" && m("SA") == "N" {
		return 0
	}

	eq1, eq2, eq3, eq4, eq5, eq6 := macroVector40(m)
	key := func(e1, e2, e3, e4, e5, e6 int) string {
		return strconv.Itoa(e1) + strconv.Itoa(e2) + strconv.Itoa(e3) + strconv.Itoa(e4) + strconv.Itoa(e5) + strconv.Itoa(e6)
	}
	// An undefined entry is undefined in JavaScript, which turns every
	// subtraction into NaN; NaN does the same here.
	lookup := func(k string) float64 {
		if v, ok := first40Lookup[k]; ok {
			return v
		}
		return math.NaN()
	}
	value := lookup(key(eq1, eq2, eq3, eq4, eq5, eq6))

	scoreEQ1Lower := lookup(key(eq1+1, eq2, eq3, eq4, eq5, eq6))
	scoreEQ2Lower := lookup(key(eq1, eq2+1, eq3, eq4, eq5, eq6))
	var scoreEQ3EQ6Lower float64
	switch {
	case eq3 == 1 && eq6 == 1, eq3 == 0 && eq6 == 1:
		scoreEQ3EQ6Lower = lookup(key(eq1, eq2, eq3+1, eq4, eq5, eq6))
	case eq3 == 1 && eq6 == 0:
		scoreEQ3EQ6Lower = lookup(key(eq1, eq2, eq3, eq4, eq5, eq6+1))
	case eq3 == 0 && eq6 == 0:
		left := lookup(key(eq1, eq2, eq3, eq4, eq5, eq6+1))
		right := lookup(key(eq1, eq2, eq3+1, eq4, eq5, eq6))
		// "left > right ? left : right", with NaN comparing false.
		if left > right {
			scoreEQ3EQ6Lower = left
		} else {
			scoreEQ3EQ6Lower = right
		}
	default:
		scoreEQ3EQ6Lower = lookup(key(eq1, eq2, eq3+1, eq4, eq5, eq6+1))
	}
	scoreEQ4Lower := lookup(key(eq1, eq2, eq3, eq4+1, eq5, eq6))
	scoreEQ5Lower := lookup(key(eq1, eq2, eq3, eq4, eq5+1, eq6))

	// The highest severity vectors of the MacroVector, composed in the
	// order of the original loops.
	var maxVectors []string
	for _, a := range first40MaxComposed.eq1[eq1] {
		for _, b := range first40MaxComposed.eq2[eq2] {
			for _, c := range first40MaxComposed.eq3eq6[eq3][eq6] {
				for _, d := range first40MaxComposed.eq4[eq4] {
					for _, e := range first40MaxComposed.eq5[eq5] {
						maxVectors = append(maxVectors, a+b+c+d+e)
					}
				}
			}
		}
	}

	// The first max vector that the scored vector does not exceed. If none
	// fits, the distances of the last one remain, as in the original.
	var dAV, dPR, dUI, dAC, dAT, dVC, dVI, dVA, dSC, dSI, dSA, dCR, dIR, dAR float64
	for _, mv := range maxVectors {
		x := metricsOf(mv)
		dAV = levels["AV"][m("AV")] - levels["AV"][x["AV"]]
		dPR = levels["PR"][m("PR")] - levels["PR"][x["PR"]]
		dUI = levels["UI"][m("UI")] - levels["UI"][x["UI"]]
		dAC = levels["AC"][m("AC")] - levels["AC"][x["AC"]]
		dAT = levels["AT"][m("AT")] - levels["AT"][x["AT"]]
		dVC = levels["VC"][m("VC")] - levels["VC"][x["VC"]]
		dVI = levels["VI"][m("VI")] - levels["VI"][x["VI"]]
		dVA = levels["VA"][m("VA")] - levels["VA"][x["VA"]]
		dSC = levels["SC"][m("SC")] - levels["SC"][x["SC"]]
		dSI = levels["SI"][m("SI")] - levels["SI"][x["SI"]]
		dSA = levels["SA"][m("SA")] - levels["SA"][x["SA"]]
		dCR = levels["CR"][m("CR")] - levels["CR"][x["CR"]]
		dIR = levels["IR"][m("IR")] - levels["IR"][x["IR"]]
		dAR = levels["AR"][m("AR")] - levels["AR"][x["AR"]]
		if dAV < 0 || dPR < 0 || dUI < 0 || dAC < 0 || dAT < 0 || dVC < 0 || dVI < 0 || dVA < 0 ||
			dSC < 0 || dSI < 0 || dSA < 0 || dCR < 0 || dIR < 0 || dAR < 0 {
			continue
		}
		break
	}

	distEQ1 := dAV + dPR + dUI
	distEQ2 := dAC + dAT
	distEQ3EQ6 := dVC + dVI + dVA + dCR + dIR + dAR
	distEQ4 := dSC + dSI + dSA

	const step = 0.1
	availEQ1 := value - scoreEQ1Lower
	availEQ2 := value - scoreEQ2Lower
	availEQ3EQ6 := value - scoreEQ3EQ6Lower
	availEQ4 := value - scoreEQ4Lower
	availEQ5 := value - scoreEQ5Lower

	maxEQ1 := first40MaxSeverity.eq1[eq1] * step
	maxEQ2 := first40MaxSeverity.eq2[eq2] * step
	maxEQ3EQ6 := first40MaxSeverity.eq3eq6[eq3][eq6] * step
	maxEQ4 := first40MaxSeverity.eq4[eq4] * step

	n := 0
	var normEQ1, normEQ2, normEQ3EQ6, normEQ4, normEQ5 float64
	if !math.IsNaN(availEQ1) {
		n++
		normEQ1 = availEQ1 * (distEQ1 / maxEQ1)
	}
	if !math.IsNaN(availEQ2) {
		n++
		normEQ2 = availEQ2 * (distEQ2 / maxEQ2)
	}
	if !math.IsNaN(availEQ3EQ6) {
		n++
		normEQ3EQ6 = availEQ3EQ6 * (distEQ3EQ6 / maxEQ3EQ6)
	}
	if !math.IsNaN(availEQ4) {
		n++
		normEQ4 = availEQ4 * (distEQ4 / maxEQ4)
	}
	if !math.IsNaN(availEQ5) {
		n++
		normEQ5 = availEQ5 * 0
	}

	mean := 0.0
	if n != 0 {
		mean = (normEQ1 + normEQ2 + normEQ3EQ6 + normEQ4 + normEQ5) / float64(n)
	}
	value -= mean
	if value < 0 {
		value = 0
	}
	if value > 10 {
		value = 10
	}
	// JavaScript Math.round rounds ties towards +∞; for the non-negative
	// values here that is what math.Round does.
	return math.Round(value*10) / 10
}

// modifiable maps a base metric to the environmental metric that
// overrides it.
var modifiable = map[string]string{
	"AV": "MAV", "AC": "MAC", "AT": "MAT", "PR": "MPR", "UI": "MUI",
	"VC": "MVC", "VI": "MVI", "VA": "MVA", "SC": "MSC", "SI": "MSI", "SA": "MSA",
}

// levels are the severity levels of cvss_score.js, as the same
// floating-point literals.
var levels = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
	"PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2},
	"AC": {"L": 0.0, "H": 0.1},
	"AT": {"N": 0.0, "P": 0.1},
	"VC": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VI": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VA": {"H": 0.0, "L": 0.1, "N": 0.2},
	"SC": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"CR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"IR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

// metricsOf splits a composed max vector ("AV:N/PR:N/…/") into metrics.
func metricsOf(v string) map[string]string {
	out := make(map[string]string, 16)
	for part := range strings.SplitSeq(strings.TrimSuffix(v, "/"), "/") {
		k, val, _ := strings.Cut(part, ":")
		out[k] = val
	}
	return out
}

// macroVector40 returns the EQ levels (cvss_score.js macroVector()).
func macroVector40(m func(string) string) (eq1, eq2, eq3, eq4, eq5, eq6 int) {
	av, pr, ui := m("AV"), m("PR"), m("UI")
	switch {
	case av == "N" && pr == "N" && ui == "N":
		eq1 = 0
	case (av == "N" || pr == "N" || ui == "N") && av != "P":
		eq1 = 1
	default:
		eq1 = 2
	}
	if m("AC") != "L" || m("AT") != "N" {
		eq2 = 1
	}
	vc, vi, va := m("VC"), m("VI"), m("VA")
	switch {
	case vc == "H" && vi == "H":
		eq3 = 0
	case vc == "H" || vi == "H" || va == "H":
		eq3 = 1
	default:
		eq3 = 2
	}
	switch {
	case m("MSI") == "S" || m("MSA") == "S":
		eq4 = 0
	case m("SC") == "H" || m("SI") == "H" || m("SA") == "H":
		eq4 = 1
	default:
		eq4 = 2
	}
	switch m("E") {
	case "P":
		eq5 = 1
	case "U":
		eq5 = 2
	}
	required := (m("CR") == "H" && vc == "H") || (m("IR") == "H" && vi == "H") || (m("AR") == "H" && va == "H")
	if !required {
		eq6 = 1
	}
	return eq1, eq2, eq3, eq4, eq5, eq6
}
