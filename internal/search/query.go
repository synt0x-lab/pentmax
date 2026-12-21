// Package search finds engagements, findings, library templates and
// clients by words, within what the reader may see.
//
// Invariants enforced here, not in the callers:
//   - The full-text query is built from the user's words, never passed
//     through: only letters, digits, marks and underscores reach MySQL, so
//     no boolean operator, quote or wildcard of the user's has an effect
//     other than the ones this package writes.
//   - Engagement data is read through the internal query scope;
//     purged engagements are never found.
//   - Results are ordered by kind and last change, not by relevance, which
//     MySQL computes over the whole table, including rows the reader cannot
//     see.
package search

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits (the API spec states the same).
const (
	MinQueryLength = 2
	MaxQueryLength = 200
	// MaxTerms bounds the words and phrases of a query.
	MaxTerms = 10
	// MinWordLength and MaxWordLength are InnoDB's defaults
	// (innodb_ft_min_token_size, innodb_ft_max_token_size): shorter and
	// longer words are not in the index.
	MinWordLength = 3
	MaxWordLength = 84
)

// FieldError rejects the query.
type FieldError = findings.FieldError

// stopwords is InnoDB's default stop word list
// (INFORMATION_SCHEMA.INNODB_FT_DEFAULT_STOPWORD): such words are not in
// the index, and a required one would match nothing.
var stopwords = map[string]bool{
	"a": true, "about": true, "an": true, "are": true, "as": true, "at": true, "be": true, "by": true, "com": true,
	"de": true, "en": true, "for": true, "from": true, "how": true, "i": true, "in": true, "is": true, "it": true,
	"la": true, "of": true, "on": true, "or": true, "that": true, "the": true, "this": true, "to": true, "was": true,
	"what": true, "when": true, "where": true, "who": true, "will": true, "with": true, "und": true, "www": true,
}

// Query is a parsed search.
type Query struct {
	// Expr is the boolean-mode expression, empty when no word is usable.
	Expr string
	// Words are the usable words in lower case, for excerpts.
	Words []string
	// Ignored are the words that cannot be searched (too short, too long,
	// stop words), in lower case.
	Ignored []string
}

// ParseQuery turns user input into a boolean-mode expression: every word
// is required and matches as a prefix; a quoted run of words is a phrase.
// A word with inner punctuation (app.example.test) is split into words.
func ParseQuery(s string) (Query, error) {
	if strings.TrimSpace(s) == "" {
		return Query{}, &FieldError{Field: "query", Reason: findings.ReasonRequired}
	}
	in := s
	s, ok := validate.Line(s, MinQueryLength, MaxQueryLength)
	if !ok {
		reason := findings.ReasonInvalid
		if utf8.RuneCountInString(strings.TrimSpace(in)) > MaxQueryLength {
			reason = findings.ReasonTooLong
		}
		return Query{}, &FieldError{Field: "query", Reason: reason}
	}
	var q Query
	var terms []string
	seen := map[string]bool{}
	ignore := func(w string) {
		if !slices.Contains(q.Ignored, w) {
			q.Ignored = append(q.Ignored, w)
		}
	}
	addWord := func(w string) {
		if !usable(w) {
			ignore(w)
			return
		}
		if t := "+" + w + "*"; !seen[t] {
			seen[t] = true
			terms = append(terms, t)
		}
		if !slices.Contains(q.Words, w) {
			q.Words = append(q.Words, w)
		}
	}
	for _, c := range chunks(s) {
		words := splitWords(c.text)
		if c.phrase && len(words) > 1 && all(words, usable) {
			if t := `+"` + strings.Join(words, " ") + `"`; !seen[t] {
				seen[t] = true
				terms = append(terms, t)
			}
			for _, w := range words {
				if !slices.Contains(q.Words, w) {
					q.Words = append(q.Words, w)
				}
			}
			continue
		}
		for _, w := range words {
			addWord(w)
		}
	}
	if len(terms) > MaxTerms {
		return Query{}, &FieldError{Field: "query", Reason: findings.ReasonTooMany}
	}
	q.Expr = strings.Join(terms, " ")
	return q, nil
}

type chunk struct {
	text   string
	phrase bool
}

// chunks splits s at white space outside double quotes; quoted text is one
// phrase chunk (an unclosed quote runs to the end).
func chunks(s string) []chunk {
	var out []chunk
	var b strings.Builder
	quoted := false
	flush := func(phrase bool) {
		if b.Len() > 0 {
			out = append(out, chunk{text: b.String(), phrase: phrase})
			b.Reset()
		}
	}
	for _, r := range s {
		switch {
		case r == '"':
			flush(quoted)
			quoted = !quoted
		case unicode.IsSpace(r) && !quoted:
			flush(false)
		default:
			b.WriteRune(r)
		}
	}
	flush(quoted)
	return out
}

// splitWords returns the words of s in lower case: runs of letters,
// digits, marks and underscores, as InnoDB's parser sees them.
func splitWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !isWordRune(r) })
}

func isWordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

func usable(w string) bool {
	n := utf8.RuneCountInString(w)
	return n >= MinWordLength && n <= MaxWordLength && !stopwords[w]
}

func all(words []string, ok func(string) bool) bool {
	for _, w := range words {
		if !ok(w) {
			return false
		}
	}
	return true
}

// Excerpt returns up to about 200 characters of text around the first
// occurrence of one of words (in lower case), with white space collapsed,
// and whether a word occurred. Without an occurrence it is the beginning.
func Excerpt(text string, words []string) (string, bool) {
	const before, size = 60, 200
	runes := []rune(text)
	lower := make([]rune, len(runes))
	for i, r := range runes {
		lower[i] = unicode.ToLower(r)
	}
	at := -1
	for _, w := range words {
		if i := indexRunes(lower, []rune(w)); i >= 0 && (at < 0 || i < at) {
			at = i
		}
	}
	start := 0
	if at > before {
		start = at - before
	}
	end := min(len(runes), start+size)
	out := strings.Join(strings.Fields(string(runes[start:end])), " ")
	if start > 0 {
		out = "…" + out
	}
	if end < len(runes) {
		out += "…"
	}
	return out, at >= 0
}

func indexRunes(s, sub []rune) int {
	if len(sub) == 0 {
		return -1
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if slices.Equal(s[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}
