package server

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/ratelimit"
	"github.com/synt0x-lab/pentmax/internal/search"
)

// Searcher runs searches within the caller's query scope (search.Service).
type Searcher interface {
	Search(ctx context.Context, sc policy.InternalScope, text string, kinds []search.Kind) (search.Results, error)
}

// noSearch is used without a database (unit tests): the query is checked,
// nothing is found.
type noSearch struct{}

func (noSearch) Search(_ context.Context, _ policy.InternalScope, text string, _ []search.Kind) (search.Results, error) {
	q, err := search.ParseQuery(text)
	if err != nil {
		return search.Results{}, err
	}
	return search.Results{Words: q.Words, Ignored: q.Ignored}, nil
}

// searchAPI implements POST /search. The words travel in the body, so they
// stay out of URLs and access logs; the search is not audited, like other
// reads.
type searchAPI struct {
	svc Searcher
	log *slog.Logger
}

func (a *searchAPI) search(w http.ResponseWriter, r *http.Request) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.SearchRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	var kinds []search.Kind
	if req.Kinds != nil {
		for _, k := range *req.Kinds {
			kinds = append(kinds, search.Kind(k))
		}
	}
	res, err := a.svc.Search(r.Context(), sc, req.Query, kinds)
	var fe *search.FieldError
	switch {
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field of the request is not valid.",
		})
		return
	case err != nil:
		a.log.ErrorContext(r.Context(), "search failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	out := internalapi.SearchResults{
		Words: nonNil(res.Words), Ignored: nonNil(res.Ignored),
		Items: make([]internalapi.SearchResult, 0, len(res.Items)), More: make([]internalapi.SearchKind, 0, len(res.More)),
	}
	for _, k := range res.More {
		out.More = append(out.More, internalapi.SearchKind(k))
	}
	for _, it := range res.Items {
		item := internalapi.SearchResult{
			Kind: internalapi.SearchKind(it.Kind), Id: it.ID, Title: it.Title, Excerpt: it.Excerpt,
			EngagementId: it.EngagementID, UpdatedAt: it.UpdatedAt,
			Field: optional(it.Field), EngagementName: optional(it.EngagementName), ClientName: optional(it.ClientName),
			Locale: optional(it.Locale),
		}
		if it.Severity != "" {
			s := internalapi.Severity(it.Severity)
			item.Severity = &s
		}
		if it.Status != "" {
			s := internalapi.FindingStatus(it.Status)
			item.Status = &s
		}
		if it.State != "" {
			s := internalapi.EngagementState(it.State)
			item.State = &s
		}
		out.Items = append(out.Items, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// patternSearch is the one internal route counted per user.
const patternSearch = "POST /api/internal/search"

// limitSearch returns the wrapper that counts searches per signed-in user
// (search.rate_limit per search.rate_window): each runs a
// full-text query per kind, so a loop of them is the cheapest way for a
// signed-in user or a stolen session to load the database. It counts after
// the route's policy and before the body is read; a refusal is logged, not
// audited, like the portal limit.
func limitSearch(l *ratelimit.Limiter, log *slog.Logger) func(string, http.Handler) http.Handler {
	return func(pattern string, h http.Handler) http.Handler {
		if pattern != patternSearch {
			return h
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := current(r)
			if !ok { // the policy admits only signed-in internal users
				writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
				return
			}
			if ok, wait := l.Take(p.UserID.String()); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
				log.WarnContext(r.Context(), "search rate limit reached", "user_id", p.UserID.String())
				writeProblemCode(w, r, http.StatusTooManyRequests, "rate_limited", "Too many searches in a short time. Try again later.")
				return
			}
			h.ServeHTTP(w, r)
		})
	}
}

// optional returns nil for a zero value, so that the field is left out.
func optional[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}
