package sarif

// SchemaURI names the official schema of SARIF 2.1.0 (errata 01), which every
// export follows; testdata holds it.
const SchemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

// The parts of a SARIF log that an export uses, in the order they are written.
// Properties of our own are only in property bags, as the format wants it.
type (
	sarifLog struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []run  `json:"runs"`
	}
	run struct {
		Tool              tool              `json:"tool"`
		AutomationDetails automationDetails `json:"automationDetails"`
		Language          string            `json:"language,omitempty"`
		Taxonomies        []taxonomy        `json:"taxonomies,omitempty"`
		Results           []result          `json:"results"`
	}
	automationDetails struct {
		ID string `json:"id"`
	}
	tool struct {
		Driver driver `json:"driver"`
	}
	driver struct {
		Name                string         `json:"name"`
		Version             string         `json:"version"`
		InformationURI      string         `json:"informationUri"`
		SupportedTaxonomies []componentRef `json:"supportedTaxonomies,omitempty"`
		Rules               []rule         `json:"rules"`
	}
	componentRef struct {
		Name  string `json:"name"`
		Index int    `json:"index"`
	}
	message struct {
		Text string `json:"text"`
	}
	rule struct {
		ID                   string          `json:"id"`
		ShortDescription     message         `json:"shortDescription"`
		FullDescription      message         `json:"fullDescription"`
		Help                 *message        `json:"help,omitempty"`
		DefaultConfiguration configuration   `json:"defaultConfiguration"`
		Properties           *ruleProperties `json:"properties,omitempty"`
	}
	configuration struct {
		Level string `json:"level"`
	}
	ruleProperties struct {
		// SecuritySeverity is a CVSS score that agrees with the severity; the name is a convention of
		// GitHub that other tools read too.
		SecuritySeverity string `json:"security-severity"`
	}
	taxonomy struct {
		Name             string  `json:"name"`
		Version          string  `json:"version"`
		Organization     string  `json:"organization"`
		InformationURI   string  `json:"informationUri"`
		ShortDescription message `json:"shortDescription"`
		// IsComprehensive is false: only the entries in use are listed.
		IsComprehensive bool    `json:"isComprehensive"`
		Taxa            []taxon `json:"taxa"`
	}
	taxon struct {
		ID               string  `json:"id"`
		ShortDescription message `json:"shortDescription"`
		HelpURI          string  `json:"helpUri"`
	}
	taxonRef struct {
		ID            string       `json:"id"`
		Index         int          `json:"index"`
		ToolComponent componentRef `json:"toolComponent"`
	}
	result struct {
		RuleID       string           `json:"ruleId"`
		RuleIndex    int              `json:"ruleIndex"`
		Kind         string           `json:"kind"`
		Level        string           `json:"level"`
		Message      message          `json:"message"`
		Locations    []location       `json:"locations,omitempty"`
		Taxa         []taxonRef       `json:"taxa,omitempty"`
		Fingerprints fingerprints     `json:"fingerprints"`
		Properties   resultProperties `json:"properties"`
	}
	location struct {
		LogicalLocations []logicalLocation `json:"logicalLocations"`
	}
	logicalLocation struct {
		FullyQualifiedName string           `json:"fullyQualifiedName"`
		Kind               string           `json:"kind"`
		Properties         *assetProperties `json:"properties,omitempty"`
	}
	assetProperties struct {
		Ports string `json:"ports"`
	}
	fingerprints struct {
		FindingID string `json:"pentmaxFindingId/v1"`
	}
	resultProperties struct {
		Severity          string    `json:"severity"`
		FindingStatus     string    `json:"findingStatus"`
		RemediationStatus string    `json:"remediationStatus"`
		CWE               string    `json:"cwe,omitempty"`
		CVSS              *cvssData `json:"cvss,omitempty"`
		Tags              []string  `json:"tags"`
	}
	cvssData struct {
		Version string `json:"version"`
		Vector  string `json:"vector"`
		Score   string `json:"score"`
	}
)
