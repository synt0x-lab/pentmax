package report

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/imaging"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// RetestData is the root of data.json for a retest report (KindRetest): the results of one completed retest round, with the findings
// as the final report version it refers to showed them. The findings'
// current texts, the client's notes and the remediation history are not
// part of it: the original report holds the details.
type RetestData struct {
	// Schema is SchemaVersion.
	Schema int `json:"schema"`
	// Kind is KindRetest.
	Kind        string     `json:"kind"`
	GeneratedAt Time       `json:"generated_at"`
	Locale      string     `json:"locale"`
	Engagement  Engagement `json:"engagement"`
	// Original is the report version the retest report refers to.
	Original Original `json:"original"`
	Round    Round    `json:"round"`
	// Results are ordered by the reference of their finding in the
	// original.
	Results []Result      `json:"results"`
	Summary RetestSummary `json:"summary"`
}

// Original names the final report version a retest report refers to, by
// number and by the SHA-256 of its PDF and of its data (lowercase hex).
type Original struct {
	Number          int    `json:"number"`
	GeneratedAt     Time   `json:"generated_at"`
	FinalizedAt     Time   `json:"finalized_at"`
	PDFSHA256       string `json:"pdf_sha256"`
	DataSHA256      string `json:"data_sha256"`
	Template        string `json:"template"`
	TemplateVersion int    `json:"template_version"`
}

// Round is the retest round. RequestedVia is portal (by the client) or
// internal (by the team).
type Round struct {
	Number       int    `json:"number"`
	RequestedVia string `json:"requested_via"`
	RequestedAt  Time   `json:"requested_at"`
	StartedAt    Time   `json:"started_at"`
	CompletedAt  Time   `json:"completed_at"`
}

// Result is the result of retesting one finding. Ref, Title and Severity
// are those of the original report version. Note is the team's note and
// may reference the result's Evidence (evidence:N).
type Result struct {
	Ref      int           `json:"ref"`
	Title    string        `json:"title"`
	Severity string        `json:"severity"`
	Result   string        `json:"result"`
	TestedBy Person        `json:"tested_by"`
	TestedAt Time          `json:"tested_at"`
	Note     markdown.Node `json:"note"`
	Evidence []Evidence    `json:"evidence"`
}

// RetestSummary counts the results.
type RetestSummary struct {
	Findings    int `json:"findings"`
	Resolved    int `json:"resolved"`
	NotResolved int `json:"not_resolved"`
	NotTested   int `json:"not_tested"`
}

// The results of a retest.
const (
	resultResolved    = "resolved"
	resultNotResolved = "not_resolved"
	resultNotTested   = "not_tested"
)

var (
	// ErrRoundNotCompleted means the retest round is not completed.
	ErrRoundNotCompleted = errors.New("the retest round is not completed")
	// ErrOriginalInvalid means the report version a retest report refers to
	// is not a final report of the engagement.
	ErrOriginalInvalid = errors.New("the original report version is not a final report")
	// ErrNotInOriginal means a finding of the round is not in the original
	// report version.
	ErrNotInOriginal = errors.New("a finding of the round is not in the original report version")
)

// RetestSnapshot reads the data of a retest report: round rid of engagement
// eid, referring to report version original, within the scope, in one
// read-only REPEATABLE READ transaction like Snapshot.
func (b *Builder) RetestSnapshot(ctx context.Context, sc policy.InternalScope, eid, rid, original id.ID, generatedAt time.Time) (*Snapshot, error) {
	tx, err := b.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("starting snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // read-only: nothing to commit
	s, err := readRetest(ctx, store.New(tx), sc, eid, rid, original, generatedAt)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("ending snapshot: %w", err)
	}
	return s, nil
}

func readRetest(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, rid, oid id.ID, generatedAt time.Time) (*Snapshot, error) {
	all, user := sc.SQLAll(), sc.UserID
	e, err := q.GetReportEngagement(ctx, store.GetReportEngagementParams{ID: eid, ScopeAll: all, ScopeUserID: user})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading engagement: %w", err)
	}
	d := RetestData{
		Schema: SchemaVersion, Kind: KindRetest, GeneratedAt: At(generatedAt), Locale: e.ReportLocale,
		Engagement: Engagement{
			ID: e.ID.String(), Name: e.Name, State: e.State,
			Client: Client{Name: e.ClientName}, Owner: Person{Name: e.OwnerName}, Team: []Person{},
		},
		Results: []Result{},
	}
	team, err := q.ListAssignments(ctx, store.ListAssignmentsParams{EngagementID: eid, ScopeAll: all, ScopeUserID: user})
	if err != nil {
		return nil, fmt.Errorf("reading team: %w", err)
	}
	for _, m := range team {
		d.Engagement.Team = append(d.Engagement.Team, Person{Name: m.DisplayName})
	}

	r, err := q.GetReportRetest(ctx, store.GetReportRetestParams{ID: rid, EngagementID: eid, ScopeAll: all, ScopeUserID: user})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading retest round: %w", err)
	}
	if r.State != store.RetestsStateCompleted || !r.StartedAt.Valid || !r.ClosedAt.Valid {
		return nil, ErrRoundNotCompleted
	}
	d.Round = Round{
		Number: int(r.Number), RequestedVia: string(r.RequestedVia), RequestedAt: At(r.RequestedAt),
		StartedAt: At(r.StartedAt.Time), CompletedAt: At(r.ClosedAt.Time),
	}

	o, err := q.GetReportOriginal(ctx, store.GetReportOriginalParams{ID: oid, EngagementID: eid, ScopeAll: all, ScopeUserID: user})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOriginalInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("reading the original report version: %w", err)
	}
	if o.Kind != KindReport || !o.FinalizedAt.Valid || len(o.PdfSha256) == 0 || len(o.DataSha256) == 0 {
		return nil, ErrOriginalInvalid
	}
	d.Original = Original{
		Number: int(o.Number), GeneratedAt: At(o.GeneratedAt), FinalizedAt: At(o.FinalizedAt.Time),
		PDFSHA256: hex.EncodeToString(o.PdfSha256), DataSHA256: hex.EncodeToString(o.DataSha256),
		Template: o.TemplateName, TemplateVersion: int(o.TemplateVersionNumber),
	}

	s := &Snapshot{EngagementID: eid}
	if err := readResults(ctx, q, sc, eid, rid, oid, &d, s); err != nil {
		return nil, err
	}
	validate.MakeVisible(&d)
	s.Retest = &d
	return s, nil
}

func readResults(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, rid, oid id.ID, d *RetestData, s *Snapshot) error {
	all, user := sc.SQLAll(), sc.UserID
	rows, err := q.ListReportRetestResults(ctx, store.ListReportRetestResultsParams{
		ReportVersionID: oid, RetestID: rid, EngagementID: eid, ScopeAll: all, ScopeUserID: user,
	})
	if err != nil {
		return fmt.Errorf("reading retest results: %w", err)
	}
	type entry struct {
		finding id.ID
		result  Result
	}
	list := make([]entry, 0, len(rows))
	for _, r := range rows {
		if !r.Ref.Valid || !r.Title.Valid || !r.Severity.Valid {
			return ErrNotInOriginal
		}
		if !r.Result.Valid || !r.TestedAt.Valid || !r.TestedByName.Valid {
			return fmt.Errorf("finding %s of a completed round has no result", r.FindingID)
		}
		var note markdown.Node
		if r.DocVersion != markdown.Version || json.Unmarshal(r.Doc, &note) != nil || note.Type == "" {
			if note, err = markdown.ParseFor(ctx, user.String(), r.Note); err != nil {
				return err
			}
		}
		list = append(list, entry{finding: r.FindingID, result: Result{
			Ref: int(r.Ref.Int16), Title: r.Title.String, Severity: r.Severity.String, Result: r.Result.String,
			TestedBy: Person{Name: r.TestedByName.String}, TestedAt: At(r.TestedAt.Time), Note: note, Evidence: []Evidence{},
		}})
	}
	slices.SortFunc(list, func(a, b entry) int { return a.result.Ref - b.result.Ref })
	byID := make(map[id.ID]int, len(list))
	for i, e := range list {
		byID[e.finding] = i
	}

	evidence, err := q.ListReportRetestEvidence(ctx, store.ListReportRetestEvidenceParams{
		RetestID: rid, EngagementID: eid, ScopeAll: all, ScopeUserID: user,
	})
	if err != nil {
		return fmt.Errorf("reading retest evidence: %w", err)
	}
	for _, v := range evidence {
		i, ok := byID[v.FindingID]
		if !ok {
			return fmt.Errorf("retest evidence of an unknown finding %s", v.FindingID)
		}
		res := &list[i].result
		ev := Evidence{Number: int(v.Number), Caption: v.Caption, FileName: v.Filename}
		switch {
		case imaging.Status(v.PreviewStatus) == imaging.StatusAvailable && v.PreviewType.Valid && v.Width.Valid && v.Height.Valid:
			format, ok := imageFormat(v.PreviewType.String)
			if !ok {
				return fmt.Errorf("retest evidence %s has a rendition of type %q", v.ID, v.PreviewType.String)
			}
			path := fmt.Sprintf("evidence/r%d-f%d-e%d.%s", d.Round.Number, res.Ref, v.Number, format)
			ev.Image = &Image{Path: path, Format: format, Width: int(v.Width.Int32), Height: int(v.Height.Int32)}
			s.images = append(s.images, imageRef{
				path: path, retestID: rid, findingID: v.FindingID, evidenceID: v.ID, contentType: v.PreviewType.String,
			})
		case imaging.Status(v.PreviewStatus) == imaging.StatusAvailable:
			return fmt.Errorf("retest evidence %s is marked available without a rendition", v.ID)
		default:
			ev.Missing = v.PreviewStatus
		}
		res.Evidence = append(res.Evidence, ev)
	}

	for _, e := range list {
		d.Results = append(d.Results, e.result)
		d.Summary.Findings++
		switch e.result.Result {
		case resultResolved:
			d.Summary.Resolved++
		case resultNotResolved:
			d.Summary.NotResolved++
		case resultNotTested:
			d.Summary.NotTested++
		default:
			return fmt.Errorf("unknown retest result %q", e.result.Result)
		}
	}
	return nil
}
