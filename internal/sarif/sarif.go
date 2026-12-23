// Package sarif exports the findings of an engagement as SARIF 2.1.0, to
// exchange them with tools that read this format.
//
// The file holds client data, but only what a finding says: no evidence, no
// internal note or origin of a library text, no comments, no reasons, and no
// names of users, the client or the engagement. The same state exported by the
// same version of Pentmax gives the same bytes.
package sarif

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// MaxContent bounds the text and asset names of one export, in bytes. The file
// is built in memory and holds most of them twice.
const MaxContent = 16 << 20

const informationURI = "https://github.com/synt0x-lab/pentmax"

var (
	// ErrNotFound means there is no such engagement within the scope, or it
	// was purged.
	ErrNotFound = errors.New("sarif: engagement not found")
	// ErrTooLarge means the findings hold more than MaxContent.
	ErrTooLarge = errors.New("sarif: the findings are too large for one export")
)

// Options choose what is exported.
type Options struct {
	// IncludeDrafts exports findings in draft and in review too; without it,
	// only final ones.
	IncludeDrafts bool
}

// File is a finished export.
type File struct {
	Content []byte
	SHA256  [sha256.Size]byte
}

// Service exports findings.
type Service struct {
	db         *sql.DB
	audit      audit.Auditor
	version    string
	maxContent int64
	// slot lets one export be built at a time.
	slot chan struct{}
}

// ServiceOptions are the dependencies of a Service.
type ServiceOptions struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Version is the version of Pentmax, named as the version of the tool.
	Version string
}

// New returns an export service.
func New(o ServiceOptions) *Service {
	return &Service{db: o.DB, audit: o.Audit, version: o.Version, maxContent: MaxContent, slot: make(chan struct{}, 1)}
}

// Export returns the findings of an engagement within the scope. The export is
// recorded before it is returned: without the record there is no file.
func (s *Service) Export(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, o Options) (File, error) {
	content, n, err := s.build(ctx, sc, eid, o)
	if err != nil {
		return File{}, err
	}
	f := File{Content: content, SHA256: sha256.Sum256(content)}
	err = s.audit.Atomic(ctx, func(_ *sql.Tx, record func(audit.Event)) error {
		record(a.Event(audit.ActionFindingExport, audit.OutcomeSuccess, eid, map[string]string{
			"format": "sarif", "findings": strconv.Itoa(n), "include_drafts": strconv.FormatBool(o.IncludeDrafts),
			"sha256": hex.EncodeToString(f.SHA256[:]),
		}))
		return nil
	})
	if err != nil {
		return File{}, fmt.Errorf("recording the export: %w", err)
	}
	return f, nil
}

func (s *Service) build(ctx context.Context, sc policy.InternalScope, eid id.ID, o Options) ([]byte, int, error) {
	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
	d, err := s.read(ctx, sc, eid, o)
	if err != nil {
		return nil, 0, err
	}
	content, err := d.encode(s.version)
	if err != nil {
		return nil, 0, err
	}
	return content, len(d.findings), nil
}

// encode writes the file.
func (d *data) encode(version string) ([]byte, error) {
	l := d.log(version)
	validate.MakeVisible(&l)
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	// The file is never part of a page, and payloads stay readable.
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(l); err != nil {
		return nil, fmt.Errorf("writing the export: %w", err)
	}
	return b.Bytes(), nil
}

// data is what an export is made from.
type data struct {
	engagement id.ID
	locale     string
	findings   []finding // in the order of creation
}

type finding struct {
	id                                              string
	title                                           string
	severity                                        findings.Severity
	cvss                                            *cvss.Score
	cwe                                             *cwe.Entry
	status, remediation                             string
	description, impact, recommendation, references string
	assets                                          []asset
}

type asset struct{ kind, target, ports string }

// read takes everything from one snapshot.
func (s *Service) read(ctx context.Context, sc policy.InternalScope, eid id.ID, o Options) (*data, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("starting snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // read-only: nothing to commit
	q := store.New(tx)
	all, user := sc.SQLAll(), sc.UserID
	e, err := q.GetReportEngagement(ctx, store.GetReportEngagementParams{ID: eid, ScopeAll: all, ScopeUserID: user})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	var drafts int64
	if o.IncludeDrafts {
		drafts = 1
	}
	size, err := q.MeasureSarifFindings(ctx, store.MeasureSarifFindingsParams{
		EngagementID: eid, IncludeDrafts: drafts, ScopeAll: all, ScopeUserID: user,
	})
	if err != nil {
		return nil, fmt.Errorf("measuring findings: %w", err)
	}
	if size > s.maxContent {
		return nil, ErrTooLarge
	}
	rows, err := q.ListSarifFindings(ctx, store.ListSarifFindingsParams{
		EngagementID: eid, IncludeDrafts: drafts, ScopeAll: all, ScopeUserID: user,
	})
	if err != nil {
		return nil, fmt.Errorf("reading findings: %w", err)
	}
	d := &data{engagement: eid, locale: e.ReportLocale, findings: make([]finding, 0, len(rows))}
	byID := make(map[id.ID]int, len(rows))
	for i, r := range rows {
		f, err := read(ctx, user, r)
		if err != nil {
			return nil, fmt.Errorf("finding %s: %w", r.ID, err)
		}
		byID[r.ID] = i
		d.findings = append(d.findings, f)
	}
	assets, err := q.ListReportFindingAssets(ctx, store.ListReportFindingAssetsParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user})
	if err != nil {
		return nil, fmt.Errorf("reading affected assets: %w", err)
	}
	for _, a := range assets {
		// An asset of a finding that is not exported is skipped.
		if i, ok := byID[a.FindingID]; ok {
			d.findings[i].assets = append(d.findings[i].assets, asset{kind: a.Kind, target: a.Target, ports: a.Ports})
		}
	}
	return d, nil
}

func read(ctx context.Context, user id.ID, r store.ListSarifFindingsRow) (finding, error) {
	f := finding{
		id: r.ID.String(), title: r.Title, severity: findings.Severity(r.Severity), cwe: findings.StoredCWE(r.Cwe),
		status: r.Status, remediation: r.RemediationStatus,
	}
	var err error
	if f.cvss, err = findings.StoredScore(r.CvssVector, r.CvssTenths); err != nil {
		return finding{}, err
	}
	var docs findings.Docs
	if r.DocsVersion != markdown.Version || json.Unmarshal(r.Docs, &docs) != nil {
		if docs, err = findings.RenderDocs(ctx, user, findings.TextInput{
			Description: r.Description, Impact: r.Impact, Recommendation: r.Recommendation, References: r.Refs,
		}); err != nil {
			return finding{}, err
		}
	}
	for _, t := range []struct {
		to  *string
		doc markdown.Node
	}{
		{&f.description, docs.Description},
		{&f.impact, docs.Impact},
		{&f.recommendation, docs.Recommendation},
		{&f.references, docs.References},
	} {
		if *t.to, err = plainText(t.doc); err != nil {
			return finding{}, err
		}
	}
	return f, nil
}

// languageTag is the form of a language the schema accepts.
var languageTag = regexp.MustCompile(`^[a-zA-Z]{2}(-[a-zA-Z]{2})?$`)

// log builds the SARIF log. Nothing in it depends on the time or the user.
func (d *data) log(version string) sarifLog {
	r := run{
		Tool:              tool{Driver: driver{Name: "Pentmax", Version: version, InformationURI: informationURI, Rules: []rule{}}},
		AutomationDetails: automationDetails{ID: "pentmax/" + d.engagement.String() + "/"},
		Results:           []result{},
	}
	if languageTag.MatchString(d.locale) {
		r.Language = d.locale
	}
	cweIndex := map[int]int{}
	if tax := usedCWEs(d.findings, cweIndex); tax != nil {
		r.Taxonomies = []taxonomy{*tax}
		r.Tool.Driver.SupportedTaxonomies = []componentRef{{Name: tax.Name, Index: 0}}
	}
	for i, f := range d.findings {
		r.Tool.Driver.Rules = append(r.Tool.Driver.Rules, f.rule())
		r.Results = append(r.Results, f.result(i, cweIndex))
	}
	return sarifLog{Schema: SchemaURI, Version: "2.1.0", Runs: []run{r}}
}

// known reports whether the pinned CWE List has the finding's CWE.
func known(e *cwe.Entry) bool { return e != nil && !slices.Contains(e.Warnings, cwe.WarnUnknown) }

// usedCWEs lists the CWEs of the findings by number and fills index with their
// places, nil without any. A number that the pinned list lacks is left out: the
// taxonomy names the version of the list and must not claim it.
func usedCWEs(list []finding, index map[int]int) *taxonomy {
	var used []cwe.Entry
	for _, f := range list {
		if known(f.cwe) {
			used = append(used, *f.cwe)
		}
	}
	if len(used) == 0 {
		return nil
	}
	slices.SortFunc(used, func(a, b cwe.Entry) int { return a.ID - b.ID })
	used = slices.CompactFunc(used, func(a, b cwe.Entry) bool { return a.ID == b.ID })
	t := &taxonomy{
		Name: "CWE", Version: cwe.Version(), Organization: "MITRE", InformationURI: "https://cwe.mitre.org/",
		ShortDescription: message{Text: "The MITRE Common Weakness Enumeration"},
	}
	for i, e := range used {
		index[e.ID] = i
		n := strconv.Itoa(e.ID)
		t.Taxa = append(t.Taxa, taxon{
			ID: n, ShortDescription: message{Text: e.Name}, HelpURI: "https://cwe.mitre.org/data/definitions/" + n + ".html",
		})
	}
	return t
}

// level maps a severity to one of SARIF's three.
func level(s findings.Severity) string {
	switch s {
	case findings.SeverityCritical, findings.SeverityHigh:
		return "error"
	case findings.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func (f *finding) rule() rule {
	r := rule{
		ID: f.id, ShortDescription: message{Text: f.title}, FullDescription: message{Text: f.text()},
		DefaultConfiguration: configuration{Level: level(f.severity)},
	}
	if help := sections("", section{"Recommendation", f.recommendation}, section{"References", f.references}); help != "" {
		r.Help = &message{Text: help}
	}
	// Tools rank by the score before the level. When somebody set a severity
	// that differs from the score's, the level must decide.
	if f.cvss != nil && findings.SeverityOf(f.cvss.Rating) == f.severity {
		r.Properties = &ruleProperties{SecuritySeverity: f.cvss.String()}
	}
	return r
}

func (f *finding) result(ruleIndex int, cweIndex map[int]int) result {
	r := result{
		RuleID: f.id, RuleIndex: ruleIndex, Kind: "fail", Level: level(f.severity), Message: message{Text: escapeMessage(f.title)},
		Fingerprints: fingerprints{FindingID: f.id},
		Properties: resultProperties{
			Severity: string(f.severity), FindingStatus: f.status, RemediationStatus: f.remediation,
			Tags: []string{"remediation/" + f.remediation},
		},
	}
	if f.cwe != nil {
		r.Properties.CWE = cwe.Label(f.cwe.ID)
	}
	if known(f.cwe) {
		r.Taxa = []taxonRef{{ID: strconv.Itoa(f.cwe.ID), Index: cweIndex[f.cwe.ID], ToolComponent: componentRef{Name: "CWE", Index: 0}}}
	}
	if f.cvss != nil {
		r.Properties.CVSS = &cvssData{Version: string(f.cvss.Version), Vector: f.cvss.Vector, Score: f.cvss.String()}
	}
	if len(f.assets) > 0 {
		// One location for all: tools make a finding of their own from each.
		var l location
		for _, a := range f.assets {
			ll := logicalLocation{FullyQualifiedName: a.target, Kind: a.kind}
			if a.ports != "" {
				ll.Properties = &assetProperties{Ports: a.ports}
			}
			l.LogicalLocations = append(l.LogicalLocations, ll)
		}
		r.Locations = []location{l}
	}
	return r
}

type section struct{ heading, text string }

// text is the whole finding: some tools read nothing else of it.
func (f *finding) text() string {
	assets := make([]string, len(f.assets))
	for i, a := range f.assets {
		assets[i] = "- " + a.target
		if a.ports != "" {
			assets[i] += " (ports " + a.ports + ")"
		}
	}
	s := sections(f.description,
		section{"Impact", f.impact}, section{"Recommendation", f.recommendation}, section{"References", f.references},
		section{"Affected assets", strings.Join(assets, "\n")})
	if s == "" {
		return f.title // the format wants a text
	}
	return s
}

// sections puts a heading before every text that is not empty.
func sections(first string, rest ...section) string {
	var parts []string
	if first != "" {
		parts = append(parts, first)
	}
	for _, s := range rest {
		if s.text != "" {
			parts = append(parts, s.heading+":\n\n"+s.text)
		}
	}
	return strings.Join(parts, "\n\n")
}

// escapeMessage keeps a title from being read as a message with placeholders
// ("{0}") or embedded links ("[text](1)"), as the format defines them for the
// message of a result.
func escapeMessage(s string) string {
	return strings.NewReplacer("{", "{{", "}", "}}", "](", "] (").Replace(s)
}
