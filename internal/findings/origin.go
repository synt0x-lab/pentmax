package findings

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Origin records the Vulnatrix finding that a library template was imported
// from, and the findings created from that template. It is internal: reports
// and the portal never show any of it.
type Origin struct {
	// ID is the Vulnatrix ID ("VX-MISC-03").
	ID string
	// Version is the newest release the template was brought in line with.
	Version string
	Note    InternalNote
}

// InternalNote is what Vulnatrix says about a finding to the people who use
// it. It informs: nothing here sets a severity, a CVSS vector or a CWE.
type InternalNote struct {
	// CWE is the primary CWE of the release, also when the template has none
	// (CWEUnknown) or was given another one here.
	CWE int `json:"cwe"`
	// CWEUnknown: the pinned CWE List does not have CWE, so the template was
	// imported without one.
	CWEUnknown bool `json:"cwe_unknown,omitempty"`
	// CWERationale says why CWE was chosen; empty when it needs no reason.
	CWERationale string `json:"cwe_rationale,omitempty"`
	// CWERelated are other CWEs that fit; nil without any.
	CWERelated []int `json:"cwe_related,omitempty"`
	// TypicalCVSS is the vector of a typical case, nil without one.
	TypicalCVSS *TypicalCVSS `json:"typical_cvss,omitempty"`
}

// TypicalCVSS is an example, not a rating: the severity depends on the
// environment.
type TypicalCVSS struct {
	Vector    string `json:"vector"`
	Rationale string `json:"rationale"`
}

// StoredOrigin reads the stored origin of a template or a finding, nil for one
// that does not come from Vulnatrix.
func StoredOrigin(vid, version string, note []byte) (*Origin, error) {
	if vid == "" {
		return nil, nil //nolint:nilnil // no origin is not an error
	}
	if len(note) == 0 {
		return nil, errors.New("stored Vulnatrix origin without a note")
	}
	o := &Origin{ID: vid, Version: version}
	if err := json.Unmarshal(note, &o.Note); err != nil {
		return nil, fmt.Errorf("stored internal note: %w", err)
	}
	return o, nil
}
