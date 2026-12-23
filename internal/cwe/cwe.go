// Package cwe knows the entries of the MITRE CWE List that Pentmax is
// pinned to: whether a number exists, its names, and whether MITRE advises
// against mapping a finding to it.
//
// The list is embedded (cwe.json, made by internal/cwe/gen from the pinned
// archive), so a check needs no network and the same number is judged the same
// everywhere until the pinned version changes. A stored number that a later
// list no longer has stays readable: Describe never fails.
package cwe

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"sync"
)

//go:embed cwe.json
var listJSON []byte

// Warnings about mapping a finding to an entry (stable, part of the API).
// They inform; none of them refuses the entry.
const (
	// WarnDeprecated: MITRE withdrew the entry.
	WarnDeprecated = "deprecated"
	// WarnCategory and WarnView: the entry groups weaknesses and is not
	// one itself.
	WarnCategory = "category"
	WarnView     = "view"
	// WarnProhibited and WarnDiscouraged: MITRE's mapping usage.
	WarnProhibited  = "prohibited"
	WarnDiscouraged = "discouraged"
	// WarnUnknown: a stored number that is not in the pinned list. New
	// input with such a number is refused.
	WarnUnknown = "unknown"
)

// Entry is an entry of the list.
type Entry struct {
	ID   int
	Name string
	// Terms are other names of the entry ("XSS"), nil without any.
	Terms []string
	// Warnings say why the entry is a poor choice for a finding, in the
	// order of the constants; nil for a good one.
	Warnings []string
}

type list struct {
	version string
	entries []Entry // by ID
}

var load = sync.OnceValue(func() list {
	var raw struct {
		Version string `json:"version"`
		Entries []struct {
			ID     int      `json:"id"`
			Name   string   `json:"name"`
			Kind   string   `json:"kind"`
			Status string   `json:"status"`
			Usage  string   `json:"usage"`
			Terms  []string `json:"terms"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(listJSON, &raw); err != nil {
		panic(fmt.Sprintf("embedded cwe.json: %v", err))
	}
	l := list{version: raw.Version, entries: make([]Entry, 0, len(raw.Entries))}
	for _, r := range raw.Entries {
		e := Entry{ID: r.ID, Name: r.Name, Terms: r.Terms}
		if r.Status == "Deprecated" || r.Status == "Obsolete" {
			e.Warnings = append(e.Warnings, WarnDeprecated)
		}
		switch r.Kind {
		case "category":
			e.Warnings = append(e.Warnings, WarnCategory)
		case "view":
			e.Warnings = append(e.Warnings, WarnView)
		}
		switch r.Usage {
		case "Prohibited":
			e.Warnings = append(e.Warnings, WarnProhibited)
		case "Discouraged":
			e.Warnings = append(e.Warnings, WarnDiscouraged)
		}
		l.entries = append(l.entries, e)
	}
	return l
})

// Version is the version of the pinned CWE List.
func Version() string { return load().version }

// All returns every entry, ordered by ID.
func All() []Entry { return slices.Clone(load().entries) }

// Lookup returns the entry with the ID.
func Lookup(id int) (Entry, bool) {
	entries := load().entries
	i, ok := slices.BinarySearchFunc(entries, id, func(e Entry, id int) int { return e.ID - id })
	if !ok {
		return Entry{}, false
	}
	return entries[i], true
}

// Describe returns the entry of a stored number. One that the pinned list does
// not have gets no name and WarnUnknown.
func Describe(id int) Entry {
	if e, ok := Lookup(id); ok {
		return e
	}
	return Entry{ID: id, Warnings: []string{WarnUnknown}}
}

// Label is the usual spelling of an ID: "CWE-79".
func Label(id int) string { return "CWE-" + strconv.Itoa(id) }
