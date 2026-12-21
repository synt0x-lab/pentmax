// Package toolimport reads the output of security tools (Burp Suite issue
// exports, Nessus .nessus files, Nmap XML) into draft findings and scope
// suggestions.
//
// Files are untrusted input of arbitrary size. They are read by a streaming
// XML decoder within fixed limits (xmlsafe.go), never by interpreting a
// document type declaration, and mapped into finding texts that pass the
// same validation as typed ones. The file itself is never stored: an import
// keeps the mapped proposals until the team applies or discards them, or
// they expire.
package toolimport

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
)

// Tool names the format of an import file.
type Tool string

// The formats, recognized by their document element.
const (
	ToolBurp   Tool = "burp"
	ToolNessus Tool = "nessus"
	ToolNmap   Tool = "nmap"
)

// Limits of what one file may yield.
const (
	// MaxFindings bounds the distinct findings of one file (the findings of
	// an engagement are bounded the same, findings.MaxFindings).
	MaxFindings = 2000
	// MaxHosts bounds the distinct scope suggestions of one file (the scope
	// of an engagement is bounded the same, scope.MaxItems).
	MaxHosts = 5000
)

// Asset is an affected asset of a proposed finding, as a scope target.
type Asset struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports,omitempty"`
}

// Finding is a finding a tool reported, mapped to the fields of a finding.
// Several reports of the same issue (a Nessus plugin on many hosts, a Burp
// issue type on many URLs) are one finding with their assets.
type Finding struct {
	// Key identifies the tool's issue ("nessus:19506"); it is stored with
	// the created finding, so a later import of the same issue is marked.
	Key            string `json:"key"`
	Title          string `json:"title"`
	Severity       string `json:"severity"`
	CVSS           string `json:"cvss,omitempty"`
	Description    string `json:"description,omitempty"`
	Impact         string `json:"impact,omitempty"`
	Recommendation string `json:"recommendation,omitempty"`
	References     string `json:"references,omitempty"`
	// Assets are at most findings.MaxAssets; the others are listed in the
	// description and counted in ExtraAssets.
	Assets      []Asset `json:"assets,omitempty"`
	ExtraAssets int     `json:"extra_assets,omitempty"`
	// Confidence is Burp's (certain, firm, tentative); empty otherwise.
	Confidence string `json:"confidence,omitempty"`
	// Problem says why the finding cannot be imported; empty when it can.
	Problem *Problem `json:"problem,omitempty"`
}

// Problem is why an item cannot be imported: the field of the finding and
// the reason of its validation (findings.FieldError), or "severity" with
// "unknown_severity" for a tool severity pentmax does not know.
type Problem struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// Host is a scope suggestion: a host the file names.
type Host struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports,omitempty"`
}

// Result is what a file yields.
type Result struct {
	Tool     Tool      `json:"tool"`
	Findings []Finding `json:"findings"`
	Hosts    []Host    `json:"hosts"`
	// SkippedAssets counts affected hosts that are not valid scope targets;
	// they are named in their finding's description instead.
	SkippedAssets int `json:"skipped_assets,omitempty"`
}

// Parse reads a tool file of at most maxBytes from r. It recognizes the
// format by its document element. A file that is not well-formed XML,
// exceeds a limit or is of no known format is refused with a *FileError.
func Parse(r io.Reader, maxBytes int64) (Result, error) {
	d := newDecoder(r, maxBytes)
	root, err := d.root()
	if err != nil {
		return Result{}, err
	}
	var res Result
	switch root.Name.Local {
	case "issues":
		res, err = parseBurp(d)
	case "NessusClientData_v2":
		res, err = parseNessus(d)
	case "nmaprun":
		res, err = parseNmap(d)
	default:
		return Result{}, &FileError{Line: d.line(), Reason: ReasonUnknownFormat}
	}
	if err != nil {
		return Result{}, err
	}
	if err := d.finish(); err != nil {
		return Result{}, err
	}
	if len(res.Findings) == 0 && len(res.Hosts) == 0 {
		return Result{}, &FileError{Line: d.line(), Reason: ReasonEmpty}
	}
	return res, nil
}

// finish reads the rest of the input after the document element: only
// white space, comments and processing instructions may follow.
func (d *decoder) finish() error {
	for {
		tok, err := d.next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if cd, ok := tok.(xml.CharData); ok && len(bytes.TrimSpace(cd)) == 0 {
			continue
		}
		return &FileError{Line: d.line(), Reason: ReasonMalformed}
	}
}
