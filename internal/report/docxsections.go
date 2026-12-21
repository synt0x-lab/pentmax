package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Declared DOCX sections. A template's manifest may declare
// sections of its own for the DOCX: a position relative to the built-in
// sections, a catalog key for the title and one content source from an
// allow-list of the report data. Declarations only: no code, no
// expressions, no paths of the template's choosing. The DOCX layout draws
// them with the same Pandoc builder, so report text stays text.

// ManifestPath is the manifest of a template (templates.ManifestFile).
const ManifestPath = "template.json"

// Content modes of a findings section.
const (
	ModeTable   = "table"
	ModeDetails = "details"
)

// sectionPositions are the positions a declared section may take, per kind,
// in document order: "start" right after the table of contents, "after:X"
// after the built-in section X, "end" after everything.
var sectionPositions = map[string][]string{
	KindReport: {"start", "after:summary", "after:risk", "after:scope", "after:methodology", "after:findings", "end"},
	KindRetest: {"start", "after:summary", "after:results", "end"},
}

// dataSources are the paths of the report data a section may show as text
// (strings) or as a document tree.
var dataSources = map[string][]string{
	KindReport: {"engagement.name", "engagement.client.name", "engagement.owner.name", "management_summary"},
	KindRetest: {"engagement.name", "engagement.client.name", "engagement.owner.name"},
}

var (
	findingStatuses = []string{"draft", "in_review", "final"}
	retestResults   = []string{"resolved", "not_resolved", "not_tested"}
)

// DOCXSection is one declared section. Exactly one of Text, Data, Findings,
// Scope and Results is set.
type DOCXSection struct {
	Position string `json:"position"`
	// Title is the catalog key of the section's heading (level 1).
	Title string `json:"title"`
	// Text is a catalog key: its message, paragraphs at blank lines.
	Text string `json:"text,omitempty"`
	// Data is one of dataSources.
	Data     string          `json:"data,omitempty"`
	Findings *FindingsSource `json:"findings,omitempty"`
	Scope    *ScopeSource    `json:"scope,omitempty"`
	Results  *ResultsSource  `json:"results,omitempty"`
	// Empty is the catalog key shown when the source has nothing; without
	// it, a section with nothing to show is left out.
	Empty string `json:"empty,omitempty"`
}

// FindingsSource selects findings (report kind). Empty lists select all.
type FindingsSource struct {
	Severity []string `json:"severity,omitempty"`
	Status   []string `json:"status,omitempty"`
	// Mode is ModeTable (default) or ModeDetails (each finding in full).
	Mode string `json:"mode,omitempty"`
}

// ScopeSource selects scope items (report kind); InScope nil selects all.
type ScopeSource struct {
	InScope *bool `json:"in_scope,omitempty"`
}

// ResultsSource selects retest results (retest kind). Empty selects all.
type ResultsSource struct {
	Result []string `json:"result,omitempty"`
}

// sectionKeys are the catalog keys a section uses.
func (s *DOCXSection) keys() []string {
	var out []string
	for _, k := range []string{s.Title, s.Text, s.Empty} {
		if k != "" {
			out = append(out, k)
		}
	}
	return out
}

// ParseDOCXSections reads and checks the declarations of a manifest of the
// given kind. catalogs are the template's parsed catalogs by locale (nil
// skips the catalog checks, e.g. when rendering an accepted template); the
// en catalog must define every key, and no catalog may give one of them a
// placeholder (the layout passes no arguments). Every problem is returned,
// each naming its section.
func ParseDOCXSections(kind string, raw []json.RawMessage, catalogs map[string]map[string]string) ([]DOCXSection, []string) {
	positions, ok := sectionPositions[kind]
	if !ok {
		return nil, []string{fmt.Sprintf("docx_sections: unknown kind %q", kind)}
	}
	var out []DOCXSection
	var problems []string
	taken := map[string]int{}
	for i, r := range raw {
		at := "docx_sections[" + strconv.Itoa(i) + "]"
		add := func(format string, args ...any) { problems = append(problems, at+": "+fmt.Sprintf(format, args...)) }
		var s DOCXSection
		dec := json.NewDecoder(bytes.NewReader(r))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil {
			add("not a valid section declaration: %v", err)
			continue
		}
		switch {
		case s.Position == "":
			add("position is missing")
		case !slices.Contains(positions, s.Position):
			add("unknown position %q; a %s template may use %s", s.Position, kind, strings.Join(positions, ", "))
		default:
			if j, dup := taken[s.Position]; dup {
				add("position %q is already taken by docx_sections[%d]", s.Position, j)
			}
			taken[s.Position] = i
		}
		if s.Title == "" {
			add("title (a message key) is missing")
		}
		for _, k := range s.keys() {
			if len(k) > maxKeyLength || !keyPattern.MatchString(k) {
				add("%q is not a message key", k)
			}
		}
		for _, p := range s.sourceProblems(kind) {
			add("%s", p)
		}
		problems = append(problems, catalogProblems(at, &s, catalogs)...)
		out = append(out, s)
	}
	return out, problems
}

func (s *DOCXSection) sourceProblems(kind string) []string {
	var set []string
	if s.Text != "" {
		set = append(set, "text")
	}
	if s.Data != "" {
		set = append(set, "data")
	}
	if s.Findings != nil {
		set = append(set, "findings")
	}
	if s.Scope != nil {
		set = append(set, "scope")
	}
	if s.Results != nil {
		set = append(set, "results")
	}
	switch {
	case len(set) == 0:
		return []string{"one content source is needed: text, data, findings, scope or results"}
	case len(set) > 1:
		return []string{"only one content source is allowed, found " + strings.Join(set, ", ")}
	}
	var out []string
	notFor := func(src string) string { return fmt.Sprintf("%s is not a content source of %s templates", src, kind) }
	switch {
	case s.Data != "" && !slices.Contains(dataSources[kind], s.Data):
		out = append(out, fmt.Sprintf("unknown data path %q; a %s template may use %s", s.Data, kind, strings.Join(dataSources[kind], ", ")))
	case s.Findings != nil && kind != KindReport:
		out = append(out, notFor("findings"))
	case s.Scope != nil && kind != KindReport:
		out = append(out, notFor("scope"))
	case s.Results != nil && kind != KindRetest:
		out = append(out, notFor("results"))
	case s.Findings != nil:
		out = append(out, values("findings.severity", s.Findings.Severity, severities)...)
		out = append(out, values("findings.status", s.Findings.Status, findingStatuses)...)
		if s.Findings.Mode != "" && s.Findings.Mode != ModeTable && s.Findings.Mode != ModeDetails {
			out = append(out, fmt.Sprintf("findings.mode must be %q or %q", ModeTable, ModeDetails))
		}
	case s.Results != nil:
		out = append(out, values("results.result", s.Results.Result, retestResults)...)
	}
	return out
}

// values checks a filter list: known values, each at most once.
func values(field string, got, allowed []string) []string {
	var out []string
	for i, v := range got {
		switch {
		case !slices.Contains(allowed, v):
			out = append(out, fmt.Sprintf("%s: unknown value %q; use %s", field, v, strings.Join(allowed, ", ")))
		case slices.Index(got, v) != i:
			out = append(out, fmt.Sprintf("%s: %q appears twice", field, v))
		}
	}
	return out
}

func catalogProblems(at string, s *DOCXSection, catalogs map[string]map[string]string) []string {
	if catalogs == nil {
		return nil
	}
	var out []string
	for _, k := range s.keys() {
		if _, ok := catalogs[FallbackLocale][k]; !ok {
			out = append(out, fmt.Sprintf("%s: the message %q is missing from %s", at, k, CatalogPath(FallbackLocale)))
		}
		for _, loc := range slices.Sorted(maps.Keys(catalogs)) {
			if msg, ok := catalogs[loc][k]; ok && len(Placeholders(msg)) > 0 {
				out = append(out, fmt.Sprintf("%s: the message %q in %s has placeholders; section texts take none", at, k, CatalogPath(loc)))
			}
		}
	}
	return out
}

// manifestSections is what the DOCX layout reads of a manifest.
type manifestSections struct {
	DOCXSections []json.RawMessage `json:"docx_sections"`
}

// docxSectionsOf returns the declared sections of an accepted template for
// data of kind. The upload checked them; a template that fails now is
// refused like one with a missing message.
func docxSectionsOf(template map[string][]byte, kind string) ([]DOCXSection, error) {
	b, ok := template[ManifestPath]
	if !ok {
		return nil, nil
	}
	var m manifestSections
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, &TemplateError{Detail: ManifestPath + ": " + err.Error()}
	}
	if len(m.DOCXSections) == 0 {
		return nil, nil
	}
	secs, problems := ParseDOCXSections(kind, m.DOCXSections, nil)
	if len(problems) > 0 {
		return nil, &TemplateError{Detail: ManifestPath + ": " + strings.Join(problems, "; ")}
	}
	return secs, nil
}
