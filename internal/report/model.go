// Package report builds the data of a report: a versioned JSON
// document that report templates read as data, never as code, and the
// render bundle that carries it with the evidence images and the pentmax
// Typst library to the renderer.
//
// The data holds what a report shows and nothing more. Working notes
// (scope, window and authorization notes, the engagement description),
// client notes and contacts, emergency contacts, comments, the timeline and
// acknowledgement reasons never enter it.
package report

import (
	"encoding/json"
	"time"

	"github.com/synt0x-lab/pentmax/internal/markdown"
)

// SchemaVersion is the version of the report data (schema/report-data.v1.json).
// Bump it, with a new schema file, for every change that could break a
// template: a new version refuses the templates made for the old one. An added
// field is no such change; the schema does not require it, because the data of
// versions made before does not have it.
const SchemaVersion = 1

// TreeFormat is the document tree format the schema describes. A change of
// markdown.Version changes the data and needs a new schema version
// (TestTreeFormatMatchesMarkdown).
const TreeFormat = 1

// The kinds of report data. A template reads the data of the
// kind its manifest names.
const (
	// KindReport is the engagement's report (Data).
	KindReport = "report"
	// KindRetest is the report of one retest round (RetestData).
	KindRetest = "retest"
)

// Kinds lists the kinds of report data.
var Kinds = []string{KindReport, KindRetest}

// Data is the root of data.json for a report (KindReport).
type Data struct {
	// Schema is SchemaVersion.
	Schema int `json:"schema"`
	// Kind is KindReport.
	Kind string `json:"kind"`
	// GeneratedAt is the time the report version is made for; the caller
	// fixes it, so that the same input gives the same data.
	GeneratedAt Time `json:"generated_at"`
	// Locale is the engagement's report locale (BCP 47).
	Locale string `json:"locale"`
	// Options are the choices made for this report version.
	Options    Options    `json:"options"`
	Engagement Engagement `json:"engagement"`
	// ManagementSummary is the summary the team wrote for the engagement's
	// reports, an empty document when there is none. Templates
	// show it before the summary they generate from the data.
	ManagementSummary markdown.Node   `json:"management_summary"`
	Scope             []ScopeItem     `json:"scope"`
	TestingWindows    []Window        `json:"testing_windows"`
	Authorizations    []Authorization `json:"authorizations"`
	// Findings are ordered by severity (highest first), CVSS score (highest
	// first, findings without a score last), then creation.
	Findings []Finding `json:"findings"`
	Summary  Summary   `json:"summary"`
}

// Options are what the person making a report version chooses.
type Options struct {
	// IncludeAuthorizations asks for the authorization appendix. Without it,
	// Authorizations is empty: what a report does not show stays out of its
	// data.
	IncludeAuthorizations bool `json:"include_authorizations"`
	// FinalFindingsOnly leaves out the findings that are not final; the
	// summary counts only those included.
	FinalFindingsOnly bool `json:"final_findings_only"`
	// IncludeCWE puts the CWE of the findings into the data. Without it,
	// Finding.CWE is null.
	IncludeCWE bool `json:"include_cwe"`
}

// Engagement is the engagement a report is about.
type Engagement struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Client Client `json:"client"`
	Owner  Person `json:"owner"`
	// Team are the assigned users, by name.
	Team []Person `json:"team"`
}

// Client is the client of the engagement: its name only.
type Client struct {
	Name string `json:"name"`
}

// Person is a user by display name. E-mail addresses and roles stay out.
type Person struct {
	Name string `json:"name"`
}

// ScopeItem is an entry of the engagement's scope, without its notes.
type ScopeItem struct {
	Type    string `json:"type"`
	Target  string `json:"target"`
	Ports   string `json:"ports"`
	InScope bool   `json:"in_scope"`
}

// Window is an agreed testing window, without its notes.
type Window struct {
	StartsAt Time `json:"starts_at"`
	EndsAt   Time `json:"ends_at"`
}

// Authorization is a record of the client's authorization to test, without
// its notes; Documents counts the documents on file.
type Authorization struct {
	Type       string `json:"type"`
	GrantedBy  string `json:"granted_by"`
	GrantedAt  Time   `json:"granted_at"`
	ValidFrom  *Time  `json:"valid_from"`
	ValidUntil *Time  `json:"valid_until"`
	Documents  int    `json:"documents"`
}

// Finding is a finding with its content as document trees.
type Finding struct {
	ID string `json:"id"`
	// Ref is the finding's position in the report, from 1.
	Ref      int    `json:"ref"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	// SeveritySource is cvss or manual; a manual severity on a finding with
	// a vector is an override and SeverityReason says why.
	SeveritySource string `json:"severity_source"`
	SeverityReason string `json:"severity_reason"`
	CVSS           *CVSS  `json:"cvss"`
	// CWE is null for a finding without one and without Options.IncludeCWE.
	CWE *CWE `json:"cwe"`
	// Status is draft, in_review or final; Approved marks a final finding
	// approved by a reviewer. A report version made with
	// Options.FinalFindingsOnly includes final findings only.
	Status         string        `json:"status"`
	Approved       bool          `json:"approved"`
	Description    markdown.Node `json:"description"`
	Impact         markdown.Node `json:"impact"`
	Recommendation markdown.Node `json:"recommendation"`
	References     markdown.Node `json:"references"`
	Assets         []Asset       `json:"assets"`
	Evidence       []Evidence    `json:"evidence"`
}

// CVSS is a finding's scored vector. Score is the stored score with one
// decimal ("7.5"), ScoreTenths the same as an integer (75).
type CVSS struct {
	Version     string `json:"version"`
	Vector      string `json:"vector"`
	Score       string `json:"score"`
	ScoreTenths int    `json:"score_tenths"`
	Rating      string `json:"rating"`
	// Kind is base, temporal or environmental: the metric groups that made
	// the score.
	Kind string `json:"kind"`
}

// CWE is the weakness of a finding: an entry of the MITRE CWE List. Name is
// empty for a number the list Pentmax is pinned to does not have.
type CWE struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// Asset is an affected asset. Coverage is in_scope, out_of_scope or
// not_in_scope: its relation to the scope of the same snapshot.
type Asset struct {
	Type     string `json:"type"`
	Target   string `json:"target"`
	Ports    string `json:"ports"`
	Coverage string `json:"coverage"`
}

// Evidence is a piece of a finding's evidence, in the finding's order.
// Image is its rendition in the bundle; without one, Missing says why
// (not_image, too_large or unreadable). Uploaded originals never enter a
// bundle.
type Evidence struct {
	Number   int    `json:"number"`
	Caption  string `json:"caption"`
	FileName string `json:"file_name"`
	Image    *Image `json:"image"`
	Missing  string `json:"missing"`
}

// Image is an evidence rendition in the bundle. Width and Height are in
// pixels; Format is png or jpg.
type Image struct {
	Path   string `json:"path"`
	Format string `json:"format"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

// Summary counts the findings.
type Summary struct {
	Findings   int            `json:"findings"`
	BySeverity SeverityCounts `json:"by_severity"`
}

// SeverityCounts counts findings per severity.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Time is an instant in UTC to the second. It is written as an object with
// the ISO 8601 form and its parts, because Typst cannot parse dates from
// strings: a template builds datetime(year: t.year, …) and formats it for
// its locale.
type Time struct {
	time.Time
}

// At returns t as a report Time.
func At(t time.Time) Time { return Time{t.UTC().Truncate(time.Second)} }

type timeJSON struct {
	ISO    string `json:"iso"`
	Year   int    `json:"year"`
	Month  int    `json:"month"`
	Day    int    `json:"day"`
	Hour   int    `json:"hour"`
	Minute int    `json:"minute"`
	Second int    `json:"second"`
}

// MarshalJSON writes the object form.
func (t Time) MarshalJSON() ([]byte, error) {
	u := t.UTC()
	return json.Marshal(timeJSON{
		ISO: u.Format(time.RFC3339), Year: u.Year(), Month: int(u.Month()), Day: u.Day(),
		Hour: u.Hour(), Minute: u.Minute(), Second: u.Second(),
	})
}

// UnmarshalJSON reads the object form (tests, tools).
func (t *Time) UnmarshalJSON(b []byte) error {
	var v timeJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	p, err := time.Parse(time.RFC3339, v.ISO)
	if err != nil {
		return err
	}
	t.Time = p.UTC()
	return nil
}
