package server

import (
	"errors"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/vulnatrix"
)

// Problem codes of an import from Vulnatrix.
const (
	codeReleaseInvalid   = "release_invalid"
	codeDecisionsInvalid = "decisions_invalid"
	codeImportStale      = "import_stale"
)

const (
	patternVulnatrixPreview = "POST /api/internal/library/vulnatrix/preview"
	patternVulnatrixImport  = "POST /api/internal/library/vulnatrix/import"
	// maxVulnatrixBody fits the files at their limits in Base64 and a decision
	// for every finding.
	maxVulnatrixBody = (vulnatrix.MaxDataset+vulnatrix.MaxSchema+vulnatrix.MaxChecksums)/3*4 + 600<<10
	// maxVulnatrixDecisions is the largest number of findings in a release.
	maxVulnatrixDecisions = vulnatrix.MaxFindings
)

// vulnatrixRoutes only matches requests, like rawBodyRoutes.
var vulnatrixRoutes = func() *http.ServeMux {
	m := http.NewServeMux() // nosemgrep: pentmax.go.route-outside-registry
	m.Handle(patternVulnatrixPreview, http.NotFoundHandler())
	m.Handle(patternVulnatrixImport, http.NotFoundHandler())
	return m
}()

// isVulnatrixUpload reports whether r carries the files of a release.
func isVulnatrixUpload(r *http.Request) bool {
	_, pattern := vulnatrixRoutes.Handler(r)
	return pattern == patternVulnatrixPreview || pattern == patternVulnatrixImport
}

func releaseFiles(f internalapi.VulnatrixFiles) vulnatrix.Files {
	return vulnatrix.Files{Dataset: f.Dataset, Schema: f.Schema, Checksums: f.Checksums}
}

func (a *libraryAPI) previewVulnatrix(w http.ResponseWriter, r *http.Request) {
	var req internalapi.VulnatrixFiles
	if !decodeJSON(w, r, &req) {
		return
	}
	p, err := a.library.PreviewVulnatrix(r.Context(), actorOf(r), releaseFiles(req))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiVulnatrixPreview(p))
}

func (a *libraryAPI) importVulnatrix(w http.ResponseWriter, r *http.Request) {
	var req internalapi.VulnatrixImportRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Items) > maxVulnatrixDecisions {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	in := library.VulnatrixImport{
		Files: releaseFiles(req.Files), SignatureConfirmed: req.SignatureConfirmed,
		Decisions: make([]library.VulnatrixDecision, 0, len(req.Items)),
	}
	for _, d := range req.Items {
		version := 0
		if d.TemplateVersion != nil {
			version = *d.TemplateVersion
		}
		if version < 0 || int64(version) > maxVersionNumber {
			writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
			return
		}
		in.Decisions = append(in.Decisions, library.VulnatrixDecision{
			ID: d.Id, Action: library.VulnatrixAction(d.Action), TemplateVersion: uint32(version), Severity: deref(d.Severity),
		})
	}
	res, err := a.library.ImportVulnatrix(r.Context(), actorOf(r), in)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, internalapi.VulnatrixImported{
		Created: res.Created, Updated: res.Updated, Overwritten: res.Overwritten, Retired: res.Retired, Confirmed: res.Confirmed,
	})
}

// maxVersionNumber is the largest version of a record (INT UNSIGNED).
const maxVersionNumber = 1<<32 - 1

// writeVulnatrixError answers the errors of an import and reports whether err
// was one. Places in the files are named without quoting them.
func writeVulnatrixError(w http.ResponseWriter, r *http.Request, err error) bool {
	var (
		fe *vulnatrix.FileError
		de *library.DecisionError
		se *library.StaleError
	)
	switch {
	case errors.As(err, &fe):
		p := problem{
			Status: http.StatusBadRequest, Code: codeReleaseInvalid, Field: fe.File, Reason: fe.Reason,
			Detail: "A file of the release cannot be used.",
		}
		if fe.Path != "" {
			p.Fields = []problemField{{Field: fe.Path, Reason: fe.Reason}}
		}
		writeProblemDetails(w, r, p)
	case errors.As(err, &de):
		p := problem{Status: http.StatusBadRequest, Code: codeDecisionsInvalid, Detail: "Some findings cannot be imported as requested."}
		for _, d := range de.Problems {
			p.Fields = append(p.Fields, problemField{Field: d.ID, Reason: d.Reason})
		}
		writeProblemDetails(w, r, p)
	case errors.As(err, &se):
		p := problem{
			Status: http.StatusConflict, Code: codeImportStale,
			Detail: "Templates changed since the preview. Nothing was imported.",
		}
		for _, v := range se.IDs {
			p.Fields = append(p.Fields, problemField{Field: v, Reason: "changed"})
		}
		writeProblemDetails(w, r, p)
	default:
		return false
	}
	return true
}

func apiVulnatrixPreview(p library.VulnatrixPreview) internalapi.VulnatrixPreview {
	out := internalapi.VulnatrixPreview{
		Version: p.Release.Version, CweVersion: p.Release.CWEVersion, PinnedCweVersion: cwe.Version(),
		ChecksumsSha256: p.Release.ChecksumsSHA256, VerifyCommand: p.VerifyCommand,
		Items: make([]internalapi.VulnatrixItem, 0, len(p.Items)),
	}
	for _, it := range p.Items {
		v := internalapi.VulnatrixItem{
			Id: it.ID, Status: string(it.Status), Text: apiVulnatrixText(it.Text), Note: apiVulnatrixNote(it.Note),
			Retired: apiRetired(it.Retired), Changes: nonNil(it.Changes), SourceChanged: it.SourceChanged,
		}
		if it.CWE != 0 {
			e := cwe.Describe(it.CWE)
			v.Cwe = apiCWE(&e)
		}
		if t := it.Template; t != nil {
			v.Template = &internalapi.VulnatrixItemTemplate{
				Id: t.ID, Version: int(t.Version), Release: t.Release, Severity: internalapi.Severity(t.Severity),
				Text: apiVulnatrixText(t.Text), Cwe: apiCWE(t.CWE),
			}
		}
		out.Items = append(out.Items, v)
	}
	return out
}

func apiVulnatrixText(t findings.TextInput) internalapi.VulnatrixText {
	return internalapi.VulnatrixText{
		Title: t.Title, Description: t.Description, Impact: t.Impact, Recommendation: t.Recommendation, References: t.References,
	}
}

func apiVulnatrixNote(n findings.InternalNote) internalapi.VulnatrixNote {
	out := internalapi.VulnatrixNote{Cwe: n.CWE, CweUnknown: n.CWEUnknown, CweRationale: n.CWERationale, CweRelated: n.CWERelated}
	if out.CweRelated == nil {
		out.CweRelated = []int{}
	}
	if n.TypicalCVSS != nil {
		out.TypicalCvss = &struct {
			Rationale string `json:"rationale"`
			Vector    string `json:"vector"`
		}{Rationale: n.TypicalCVSS.Rationale, Vector: n.TypicalCVSS.Vector}
	}
	return out
}

func apiRetired(r *vulnatrix.Retired) *internalapi.VulnatrixRetired {
	if r == nil {
		return nil
	}
	return &internalapi.VulnatrixRetired{Since: r.Since, Reason: r.Reason, ReplacedBy: optional(r.ReplacedBy)}
}

func apiTemplateVulnatrix(o *library.VulnatrixOrigin) *internalapi.TemplateVulnatrix {
	if o == nil {
		return nil
	}
	return &internalapi.TemplateVulnatrix{
		Id: o.ID, Version: o.Version, Note: apiVulnatrixNote(o.Note), LocalEdit: o.LocalEdit, Retired: apiRetired(o.Retired),
	}
}

func apiFindingVulnatrix(o *findings.Origin) *internalapi.FindingVulnatrix {
	if o == nil {
		return nil
	}
	return &internalapi.FindingVulnatrix{Id: o.ID, Version: o.Version, Note: apiVulnatrixNote(o.Note)}
}
