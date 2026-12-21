package search

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// Kind is a kind of result.
type Kind string

// The kinds, in the order results are returned.
const (
	KindEngagement Kind = "engagement"
	KindFinding    Kind = "finding"
	KindTemplate   Kind = "template"
	KindClient     Kind = "client"
)

// Kinds are all kinds in result order.
var Kinds = []Kind{KindEngagement, KindFinding, KindTemplate, KindClient}

// PerKind bounds the results of one kind; more are reported, not returned.
const PerKind = 20

// Result is one hit.
type Result struct {
	Kind Kind
	ID   id.ID
	// Engagement is set for findings.
	EngagementID   *id.ID
	EngagementName string
	Title          string
	// Excerpt is text around the first word found, and Field the field it
	// comes from (description, impact, …), empty for the title.
	Excerpt, Field string
	// Severity is set for findings and templates, Status for findings,
	// State and ClientName for engagements, Locale for templates.
	Severity, Status, State, ClientName, Locale string
	UpdatedAt                                   time.Time
}

// Results are the hits of a query.
type Results struct {
	Words, Ignored []string
	Items          []Result
	// More names the kinds with more than PerKind hits.
	More []Kind
}

// Service runs searches.
type Service struct{ q *store.Queries }

// New returns a search service.
func New(db *sql.DB) *Service { return &Service{q: store.New(db)} }

// Search finds what matches text, of the given kinds (all when empty),
// within sc.
func (s *Service) Search(ctx context.Context, sc policy.InternalScope, text string, kinds []Kind) (Results, error) {
	for _, k := range kinds {
		if !slices.Contains(Kinds, k) {
			return Results{}, &FieldError{Field: "kinds", Reason: findings.ReasonInvalid}
		}
	}
	q, err := ParseQuery(text)
	if err != nil {
		return Results{}, err
	}
	out := Results{Words: nonNil(q.Words), Ignored: nonNil(q.Ignored), Items: []Result{}, More: []Kind{}}
	if q.Expr == "" {
		return out, nil
	}
	if len(kinds) == 0 {
		kinds = Kinds
	}
	for _, k := range Kinds {
		if !slices.Contains(kinds, k) {
			continue
		}
		var hits []Result
		switch k {
		case KindEngagement:
			hits, err = s.engagements(ctx, sc, q)
		case KindFinding:
			hits, err = s.findings(ctx, sc, q)
		case KindTemplate:
			hits, err = s.templates(ctx, q)
		case KindClient:
			hits, err = s.clients(ctx, sc, q)
		}
		if err != nil {
			return Results{}, err
		}
		if len(hits) > PerKind {
			hits = hits[:PerKind]
			out.More = append(out.More, k)
		}
		out.Items = append(out.Items, hits...)
	}
	return out, nil
}

type field struct{ name, text string }

// excerpt picks the first field with a word; the title counts first and
// gives no excerpt of its own.
func excerpt(title string, fields []field, words []string) (string, string) {
	if _, ok := Excerpt(title, words); ok {
		if len(fields) > 0 {
			e, _ := Excerpt(fields[0].text, words)
			return e, ""
		}
		return "", ""
	}
	for _, f := range fields {
		if e, ok := Excerpt(f.text, words); ok {
			return e, f.name
		}
	}
	if len(fields) > 0 {
		e, _ := Excerpt(fields[0].text, words)
		return e, ""
	}
	return "", ""
}

const limit = PerKind + 1

func (s *Service) engagements(ctx context.Context, sc policy.InternalScope, q Query) ([]Result, error) {
	rows, err := s.q.SearchEngagements(ctx, store.SearchEngagementsParams{
		Query: q.Expr, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("searching engagements: %w", err)
	}
	out := make([]Result, 0, len(rows))
	for _, r := range rows {
		e, f := excerpt(r.Name, []field{{"description", r.Description}}, q.Words)
		out = append(out, Result{
			Kind: KindEngagement, ID: r.ID, Title: r.Name, Excerpt: e, Field: f, State: r.State,
			ClientName: r.ClientName.String, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

func (s *Service) findings(ctx context.Context, sc policy.InternalScope, q Query) ([]Result, error) {
	rows, err := s.q.SearchFindings(ctx, store.SearchFindingsParams{
		Query: q.Expr, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("searching findings: %w", err)
	}
	out := make([]Result, 0, len(rows))
	for _, r := range rows {
		e, f := excerpt(r.Title, []field{
			{"description", r.Description}, {"impact", r.Impact}, {"recommendation", r.Recommendation}, {"references", r.Refs},
		}, q.Words)
		eid := r.EngagementID
		out = append(out, Result{
			Kind: KindFinding, ID: r.ID, EngagementID: &eid, EngagementName: r.EngagementName, Title: r.Title,
			Excerpt: e, Field: f, Severity: r.Severity, Status: r.Status, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

func (s *Service) templates(ctx context.Context, q Query) ([]Result, error) {
	rows, err := s.q.SearchTemplates(ctx, store.SearchTemplatesParams{Query: q.Expr, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("searching the library: %w", err)
	}
	out := make([]Result, 0, len(rows))
	for _, r := range rows {
		e, f := excerpt(r.Title, []field{
			{"description", r.Description}, {"impact", r.Impact}, {"recommendation", r.Recommendation}, {"references", r.Refs},
		}, q.Words)
		out = append(out, Result{
			Kind: KindTemplate, ID: r.TemplateID, Title: r.Title, Excerpt: e, Field: f, Severity: r.Severity,
			Locale: r.Locale, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

func (s *Service) clients(ctx context.Context, sc policy.InternalScope, q Query) ([]Result, error) {
	rows, err := s.q.SearchClients(ctx, store.SearchClientsParams{
		Query: q.Expr, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("searching clients: %w", err)
	}
	out := make([]Result, 0, len(rows))
	for _, r := range rows {
		out = append(out, Result{Kind: KindClient, ID: r.ID, Title: r.Name, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
