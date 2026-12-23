package report

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/imaging"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

var (
	// ErrNotFound means there is no such engagement within the scope, or it
	// was purged.
	ErrNotFound = errors.New("engagement not found")
	// ErrChanged means evidence of the snapshot was deleted before its image
	// was read; building again sees the new state.
	ErrChanged = errors.New("the engagement changed while the report was built")
	// ErrTooLarge means the bundle exceeds the renderer's limit.
	ErrTooLarge = errors.New("the report bundle is too large")
)

// Snapshot is the report data of an engagement as of one moment, with what
// is needed to fetch its evidence images.
type Snapshot struct {
	EngagementID id.ID
	// Data is the data of a report; Retest, when set, the data of a retest
	// report instead, and Data stays empty.
	Data   Data
	Retest *RetestData
	// NotFinal and TranslationNeeded count the included findings that are
	// not final and those whose text still needs a translation; OutOfScope
	// those with an affected asset the current scope does not cover;
	// StaleCVSS those whose stored score differs from the score the current
	// code gives their vector. These are what a finalization of
	// the report version warns about.
	NotFinal, TranslationNeeded, OutOfScope, StaleCVSS int
	// images are the renditions to bundle, by bundle path.
	images []imageRef
}

type imageRef struct {
	path string
	// retestID is set for the evidence of a retest result.
	retestID    id.ID
	findingID   id.ID
	evidenceID  id.ID
	contentType string
	// content is the image itself for sample data; nil for evidence, which
	// is read through the scoped attachments service.
	content []byte
}

// Builder reads report data.
type Builder struct {
	db *sql.DB
}

// NewBuilder returns a Builder reading from db.
func NewBuilder(db *sql.DB) *Builder { return &Builder{db: db} }

// Kind is the kind of the snapshot's data.
func (s *Snapshot) Kind() string {
	if s.Retest != nil {
		return KindRetest
	}
	return KindReport
}

// Locale is the locale of the snapshot's data.
func (s *Snapshot) Locale() string {
	if s.Retest != nil {
		return s.Retest.Locale
	}
	return s.Data.Locale
}

// JSON returns the snapshot's data.json (MarshalData).
func (s *Snapshot) JSON() ([]byte, error) {
	if s.Retest != nil {
		return MarshalData(s.Retest)
	}
	return MarshalData(s.Data)
}

// Snapshot reads the report data of an engagement within the scope in one
// read-only REPEATABLE READ transaction, so that every part comes from the
// same state. generatedAt is recorded as is (to the second); the same state,
// time and options give the same data.
func (b *Builder) Snapshot(ctx context.Context, sc policy.InternalScope, eid id.ID, generatedAt time.Time, opts Options) (*Snapshot, error) {
	tx, err := b.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("starting snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // read-only: nothing to commit
	s, err := read(ctx, store.New(tx), sc, eid, generatedAt, opts)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("ending snapshot: %w", err)
	}
	return s, nil
}

func read(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, generatedAt time.Time, opts Options) (*Snapshot, error) {
	all, user := sc.SQLAll(), sc.UserID
	e, err := q.GetReportEngagement(ctx, store.GetReportEngagementParams{ID: eid, ScopeAll: all, ScopeUserID: user})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	d := Data{
		Schema: SchemaVersion, Kind: KindReport, GeneratedAt: At(generatedAt), Locale: e.ReportLocale, Options: opts,
		Engagement: Engagement{
			ID: e.ID.String(), Name: e.Name, State: e.State,
			Client: Client{Name: e.ClientName}, Owner: Person{Name: e.OwnerName}, Team: []Person{},
		},
		Scope: []ScopeItem{}, TestingWindows: []Window{}, Authorizations: []Authorization{}, Findings: []Finding{},
	}

	team, err := q.ListAssignments(ctx, store.ListAssignmentsParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user})
	if err != nil {
		return nil, fmt.Errorf("reading team: %w", err)
	}
	for _, m := range team {
		d.Engagement.Team = append(d.Engagement.Team, Person{Name: m.DisplayName})
	}

	items, err := q.ListScopeItems(ctx, store.ListScopeItemsParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user, Limit: math.MaxInt32})
	if err != nil {
		return nil, fmt.Errorf("reading scope: %w", err)
	}
	entries := make([]scope.Entry, 0, len(items))
	for _, it := range items {
		t, err := scope.Parse(scope.Type(it.Kind), it.Target, it.Ports)
		if err != nil {
			return nil, fmt.Errorf("stored scope item does not parse: %w", err)
		}
		entries = append(entries, scope.Entry{Target: t, InScope: it.InScope})
		d.Scope = append(d.Scope, ScopeItem{Type: it.Kind, Target: it.Target, Ports: it.Ports, InScope: it.InScope})
	}

	windows, err := q.ListTestingWindows(ctx, store.ListTestingWindowsParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user, Limit: math.MaxInt32})
	if err != nil {
		return nil, fmt.Errorf("reading testing windows: %w", err)
	}
	for _, w := range windows {
		d.TestingWindows = append(d.TestingWindows, Window{StartsAt: At(w.StartsAt), EndsAt: At(w.EndsAt)})
	}

	d.ManagementSummary, err = readSummary(ctx, q, sc, eid)
	if err != nil {
		return nil, err
	}

	if opts.IncludeAuthorizations {
		auths, err := q.ListReportAuthorizations(ctx, store.ListReportAuthorizationsParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user})
		if err != nil {
			return nil, fmt.Errorf("reading authorizations: %w", err)
		}
		for _, a := range auths {
			d.Authorizations = append(d.Authorizations, Authorization{
				Type: a.Kind, GrantedBy: a.GrantedBy, GrantedAt: At(a.GrantedAt),
				ValidFrom: optionalTime(a.ValidFrom), ValidUntil: optionalTime(a.ValidUntil), Documents: int(a.Documents),
			})
		}
	}

	s := &Snapshot{EngagementID: eid}
	if err := readFindings(ctx, q, sc, eid, entries, &d, s); err != nil {
		return nil, err
	}
	validate.MakeVisible(&d)
	s.Data = d
	return s, nil
}

// readSummary returns the written management summary, an empty document
// without one. A tree of an older format is made again from the Markdown
// (nothing is written).
func readSummary(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (markdown.Node, error) {
	s, err := q.GetReportSummary(ctx, store.GetReportSummaryParams{EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return markdown.Parse(""), nil
	}
	if err != nil {
		return markdown.Node{}, fmt.Errorf("reading management summary: %w", err)
	}
	var doc markdown.Node
	if s.DocVersion != markdown.Version || json.Unmarshal(s.Doc, &doc) != nil {
		return markdown.ParseFor(ctx, sc.UserID.String(), s.Body)
	}
	return doc, nil
}

func optionalTime(t sql.NullTime) *Time {
	if !t.Valid {
		return nil
	}
	v := At(t.Time)
	return &v
}

// stored is a finding row with the values it is ordered by.
type stored struct {
	row     store.ListReportFindingsRow
	finding Finding
	tenths  int // -1 without a score
}

func readFindings(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID, entries []scope.Entry, d *Data, s *Snapshot) error {
	all, user := sc.SQLAll(), sc.UserID
	rows, err := q.ListReportFindings(ctx, store.ListReportFindingsParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user})
	if err != nil {
		return fmt.Errorf("reading findings: %w", err)
	}
	list := make([]stored, 0, len(rows))
	byID := make(map[id.ID]int, len(rows))
	// left out are the findings the options exclude; their assets and
	// evidence are skipped too.
	left := map[id.ID]bool{}
	for _, r := range rows {
		if d.Options.FinalFindingsOnly && findings.Status(r.Status) != findings.StatusFinal {
			left[r.ID] = true
			continue
		}
		f, tenths, err := finding(ctx, user, r)
		if err != nil {
			return err
		}
		if e := findings.StoredCWE(r.Cwe); e != nil && d.Options.IncludeCWE {
			f.CWE = &CWE{ID: e.ID, Name: e.Name}
		}
		list = append(list, stored{row: r, finding: f, tenths: tenths})
		if findings.Status(r.Status) != findings.StatusFinal {
			s.NotFinal++
		}
		if r.TranslationNeeded {
			s.TranslationNeeded++
		}
		if f.CVSS != nil {
			// The report shows the stored score; a different current score
			// means the scoring code changed since the finding was saved.
			if now, err := cvss.Parse(r.CvssVector); err == nil && now.Tenths != tenths {
				s.StaleCVSS++
			}
		}
	}
	slices.SortStableFunc(list, func(a, b stored) int {
		return cmp.Or(
			cmp.Compare(rank(b.finding.Severity), rank(a.finding.Severity)),
			cmp.Compare(b.tenths, a.tenths),
			a.row.CreatedAt.Compare(b.row.CreatedAt),
			cmp.Compare(a.row.ID.String(), b.row.ID.String()),
		)
	})
	for i := range list {
		list[i].finding.Ref = i + 1
		byID[list[i].row.ID] = i
	}

	assets, err := q.ListReportFindingAssets(ctx, store.ListReportFindingAssetsParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user})
	if err != nil {
		return fmt.Errorf("reading affected assets: %w", err)
	}
	for _, a := range assets {
		i, ok := byID[a.FindingID]
		if !ok && left[a.FindingID] {
			continue
		}
		if !ok {
			return fmt.Errorf("asset of an unknown finding %s", a.FindingID)
		}
		t, err := scope.Parse(scope.Type(a.Kind), a.Target, a.Ports)
		if err != nil {
			return fmt.Errorf("stored asset does not parse: %w", err)
		}
		f := &list[i].finding
		f.Assets = append(f.Assets, Asset{Type: a.Kind, Target: a.Target, Ports: a.Ports, Coverage: scope.Coverage(t, entries)})
	}

	evidence, err := q.ListReportEvidence(ctx, store.ListReportEvidenceParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user})
	if err != nil {
		return fmt.Errorf("reading evidence: %w", err)
	}
	for _, v := range evidence {
		i, ok := byID[v.FindingID]
		if !ok && left[v.FindingID] {
			continue
		}
		if !ok {
			return fmt.Errorf("evidence of an unknown finding %s", v.FindingID)
		}
		f := &list[i].finding
		ev := Evidence{Number: int(v.Number), Caption: v.Caption, FileName: v.Filename}
		switch {
		case imaging.Status(v.PreviewStatus) == imaging.StatusAvailable && v.PreviewType.Valid && v.Width.Valid && v.Height.Valid:
			format, ok := imageFormat(v.PreviewType.String)
			if !ok {
				return fmt.Errorf("evidence %s has a rendition of type %q", v.ID, v.PreviewType.String)
			}
			path := fmt.Sprintf("evidence/f%d-e%d.%s", f.Ref, v.Number, format)
			ev.Image = &Image{Path: path, Format: format, Width: int(v.Width.Int32), Height: int(v.Height.Int32)}
			s.images = append(s.images, imageRef{path: path, findingID: v.FindingID, evidenceID: v.ID, contentType: v.PreviewType.String})
		case imaging.Status(v.PreviewStatus) == imaging.StatusAvailable:
			return fmt.Errorf("evidence %s is marked available without a rendition", v.ID)
		default:
			ev.Missing = v.PreviewStatus
		}
		f.Evidence = append(f.Evidence, ev)
	}

	for _, st := range list {
		if slices.ContainsFunc(st.finding.Assets, func(a Asset) bool { return a.Coverage != scope.CoverageIn }) {
			s.OutOfScope++
		}
		d.Findings = append(d.Findings, st.finding)
		d.Summary.Findings++
		switch findings.Severity(st.finding.Severity) {
		case findings.SeverityCritical:
			d.Summary.BySeverity.Critical++
		case findings.SeverityHigh:
			d.Summary.BySeverity.High++
		case findings.SeverityMedium:
			d.Summary.BySeverity.Medium++
		case findings.SeverityLow:
			d.Summary.BySeverity.Low++
		case findings.SeverityInfo:
			d.Summary.BySeverity.Info++
		}
	}
	return nil
}

// finding converts a stored finding; trees of an older format are made
// again from the Markdown (nothing is written).
func finding(ctx context.Context, user id.ID, r store.ListReportFindingsRow) (Finding, int, error) {
	f := Finding{
		ID: r.ID.String(), Title: r.Title, Severity: r.Severity, SeveritySource: r.SeveritySource,
		SeverityReason: r.SeverityReason, Status: r.Status, Approved: r.Approved,
		Assets: []Asset{}, Evidence: []Evidence{},
	}
	if rank(f.Severity) < 0 {
		return Finding{}, 0, fmt.Errorf("finding %s has an unknown severity %q", r.ID, r.Severity)
	}
	tenths := -1
	if r.CvssVector != "" {
		sc, err := findings.StoredScore(r.CvssVector, r.CvssTenths)
		if err != nil {
			return Finding{}, 0, fmt.Errorf("finding %s: %w", r.ID, err)
		}
		f.CVSS = cvssOf(sc)
		tenths = sc.Tenths
	}
	var docs findings.Docs
	if r.DocsVersion != markdown.Version || json.Unmarshal(r.Docs, &docs) != nil {
		var err error
		docs, err = findings.RenderDocs(ctx, user, findings.TextInput{
			Description: r.Description, Impact: r.Impact, Recommendation: r.Recommendation, References: r.Refs,
		})
		if err != nil {
			return Finding{}, 0, err
		}
	}
	f.Description, f.Impact, f.Recommendation, f.References = docs.Description, docs.Impact, docs.Recommendation, docs.References
	return f, tenths, nil
}

func cvssOf(s *cvss.Score) *CVSS {
	return &CVSS{
		Version: string(s.Version), Vector: s.Vector, Score: s.String(), ScoreTenths: s.Tenths,
		Rating: string(s.Rating), Kind: string(s.Kind),
	}
}

func rank(s string) int { return slices.Index(findings.Severities, findings.Severity(s)) }

func imageFormat(contentType string) (string, bool) {
	switch contentType {
	case imaging.TypePNG:
		return "png", true
	case imaging.TypeJPEG:
		return "jpg", true
	default:
		return "", false
	}
}
