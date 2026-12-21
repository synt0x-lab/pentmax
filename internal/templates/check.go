package templates

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// ValidName reports whether s is a template name: a slug of 2 to 63
// lowercase letters, digits and '-'.
func ValidName(s string) bool { return namePattern.MatchString(s) }

func validText(s string, minLen, maxLen int) bool {
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= minLen && n <= maxLen && strings.IndexFunc(s, validate.ForbiddenInText) < 0
}

// The code check is defence in depth, not proof: it makes
// passing report data to Typst's code-loading functions hard to write by
// accident. It works on tokens of the raw text and skips neither comments
// nor strings where that could hide code.
var (
	// forbiddenWords may not appear as an identifier or part of one, in
	// code, comments or strings: eval turns a string into code, plugin runs
	// WebAssembly, std reaches every built-in under another name.
	forbiddenWords = map[string]string{
		"eval":   "eval turns text into code; report data must stay data",
		"plugin": "WebAssembly plugins are not allowed",
		"std":    "std reaches built-in functions under other names",
	}
	// pathFunctions load the file a path names: they take a single string
	// literal, so a path can never come from report data.
	pathFunctions = map[string]bool{
		"read": true, "json": true, "yaml": true, "toml": true, "csv": true, "xml": true, "cbor": true,
		"image": true, "bibliography": true,
	}
	// pdfPathFunctions are pdf.<name> functions that load a file.
	pdfPathFunctions = map[string]bool{"embed": true, "attach": true}
	// pathArguments are named arguments (of raw) that load a file.
	pathArguments = map[string]bool{"theme": true, "syntaxes": true}
	identPattern  = regexp.MustCompile(`[\p{L}_][\p{L}\p{N}_-]*`)
	packagePath   = regexp.MustCompile(`"@[A-Za-z]`)
)

// CheckCode checks every .typ file of a template.
func CheckCode(files map[string][]byte) []Problem {
	var out []Problem
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if strings.ToLower(path.Ext(p)) != ".typ" || !utf8.Valid(files[p]) {
			continue
		}
		out = append(out, checkTypst(p, string(files[p]))...)
	}
	return out
}

func checkTypst(file, src string) []Problem {
	var out []Problem
	lines := lineIndex(src)
	add := func(pos int, format string, args ...any) {
		out = append(out, Problem{File: file, Line: lines(pos), Message: fmt.Sprintf(format, args...)})
	}
	for _, m := range identPattern.FindAllStringIndex(src, -1) {
		for seg := range strings.SplitSeq(src[m[0]:m[1]], "-") {
			if why, bad := forbiddenWords[seg]; bad {
				add(m[0], "%q is not allowed: %s", seg, why)
			}
		}
	}
	for _, m := range packagePath.FindAllStringIndex(src, -1) {
		add(m[0], "packages cannot be imported: the renderer has no network; copy the files into the template")
	}
	s := scanner{src: src}
	for {
		tok, start, ok := s.next()
		if !ok {
			break
		}
		prevDot := start > 0 && src[start-1] == '.'
		switch {
		case prevDot && pdfPathFunctions[tok] && strings.HasSuffix(src[:start-1], "pdf"):
			if !s.literalCall() {
				add(start, "pdf.%s must be called with a single string literal path", tok)
			}
		case prevDot:
			// Field access, e.g. ev.image.
		case pathFunctions[tok]:
			if s.peekByte(':') {
				continue // a dictionary key or named argument, e.g. (image: …)
			}
			if !s.literalCall() {
				add(start, "%s must be called with a single string literal path; report data may not name files (evidence images: evidence-figure)", tok)
			}
		case tok == "include" || tok == "import":
			if lit, ok := s.literal(); !ok || !strings.HasSuffix(lit, ".typ") {
				add(start, "%s takes a literal path of a .typ file of the template", tok)
			}
		case pathArguments[tok] && s.peekByte(':'):
			s.skipSpace()
			s.pos++ // the colon
			if _, ok := s.literal(); !ok && !s.word("none") && !s.word("auto") {
				add(start, "%s: takes a string literal path, none or auto", tok)
			}
		}
	}
	return out
}

// lineIndex returns a function from byte offsets to 1-based line numbers.
func lineIndex(src string) func(int) int {
	var starts []int
	for i := range len(src) {
		if src[i] == '\n' {
			starts = append(starts, i)
		}
	}
	return func(pos int) int {
		n, _ := slices.BinarySearch(starts, pos)
		return n + 1
	}
}

// scanner yields the identifiers of Typst source. A string literal is
// skipped only when it is clean: on one line and free of '#', '[' and ']'.
// In markup a quote is just a character, so a "string" that could contain
// markup or code is scanned like code instead.
type scanner struct {
	src string
	pos int
}

func (s *scanner) next() (string, int, bool) {
	for s.pos < len(s.src) {
		r, size := utf8.DecodeRuneInString(s.src[s.pos:])
		switch {
		case r == '"':
			if _, ok := s.literal(); !ok {
				s.pos++
			}
		case r == '_' || unicode.IsLetter(r):
			start := s.pos
			s.pos += size
			for s.pos < len(s.src) {
				r, size := utf8.DecodeRuneInString(s.src[s.pos:])
				if r != '_' && r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
					break
				}
				s.pos += size
			}
			return s.src[start:s.pos], start, true
		default:
			s.pos += size
		}
	}
	return "", 0, false
}

func (s *scanner) skipSpace() {
	for s.pos < len(s.src) && (s.src[s.pos] == ' ' || s.src[s.pos] == '\t') {
		s.pos++
	}
}

// peekByte reports whether the next non-blank byte is c (and, for ':', not
// the start of "::").
func (s *scanner) peekByte(c byte) bool {
	i := s.pos
	for i < len(s.src) && (s.src[i] == ' ' || s.src[i] == '\t') {
		i++
	}
	return i < len(s.src) && s.src[i] == c && (c != ':' || i+1 >= len(s.src) || s.src[i+1] != ':')
}

// literal consumes a clean string literal after optional blanks and returns
// its content; on failure the position is unchanged.
func (s *scanner) literal() (string, bool) {
	save := s.pos
	s.skipSpace()
	if s.pos >= len(s.src) || s.src[s.pos] != '"' {
		s.pos = save
		return "", false
	}
	var b strings.Builder
	for i := s.pos + 1; i < len(s.src); i++ {
		switch c := s.src[i]; c {
		case '\\':
			if i+1 < len(s.src) && s.src[i+1] != '\n' {
				b.WriteByte(s.src[i+1])
				i++
				continue
			}
			s.pos = save
			return "", false
		case '"':
			s.pos = i + 1
			return b.String(), true
		case '\n', '#', '[', ']':
			s.pos = save
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	s.pos = save
	return "", false
}

// literalCall consumes "( literal )" or "( literal ," and reports whether
// that is what followed.
func (s *scanner) literalCall() bool {
	save := s.pos
	s.skipSpace()
	if s.pos >= len(s.src) || s.src[s.pos] != '(' {
		s.pos = save
		return false
	}
	s.pos++
	if _, ok := s.literal(); !ok {
		s.pos = save
		return false
	}
	s.skipSpace()
	if s.pos < len(s.src) && (s.src[s.pos] == ')' || s.src[s.pos] == ',') {
		return true
	}
	s.pos = save
	return false
}

// word consumes the identifier w if it follows (after blanks).
func (s *scanner) word(w string) bool {
	save := s.pos
	s.skipSpace()
	if strings.HasPrefix(s.src[s.pos:], w) {
		end := s.pos + len(w)
		if end >= len(s.src) || s.src[end] != '_' && s.src[end] != '-' && !isAlnum(s.src[end]) {
			s.pos = end
			return true
		}
	}
	s.pos = save
	return false
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

var catalogFile = regexp.MustCompile(`^i18n/([^/]+)\.json$`)

// literalKey finds t("key") calls whose key is a literal (not the start of
// a computed key such as t("severity." + f.severity)).
var literalKey = regexp.MustCompile(`(?:^|[^\p{L}\p{N}_.-])t\(\s*"([^"\\\n]*)"\s*[,)]`)

// maxListed bounds the keys a warning lists.
const maxListed = 10

// checkCatalogs checks the catalogs: errors for malformed
// catalogs, an en catalog without the library's messages and literal keys
// en does not define; warnings for incomplete or unconfigured locales.
func checkCatalogs(files map[string][]byte, configured []string) (locales []string, errs, warnings []Problem) {
	catalogs := map[string]map[string]string{}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if !strings.HasPrefix(p, report.CatalogDir+"/") {
			continue
		}
		m := catalogFile.FindStringSubmatch(p)
		if m == nil || !config.ValidLocale(m[1]) {
			errs = append(errs, Problem{File: p, Message: "the catalog directory holds <locale>.json files with canonical locales such as de or pt-BR"})
			continue
		}
		c, err := report.ParseCatalog(files[p])
		if err != nil {
			errs = append(errs, Problem{File: p, Message: err.Error()})
			continue
		}
		catalogs[m[1]] = c
		locales = append(locales, m[1])
	}
	slices.SortFunc(locales, func(a, b string) int {
		switch {
		case a == b:
			return 0
		case a == report.FallbackLocale:
			return -1
		case b == report.FallbackLocale:
			return 1
		default:
			return strings.Compare(a, b)
		}
	})
	en, ok := catalogs[report.FallbackLocale]
	if !ok {
		return locales, errs, warnings
	}
	enPath := report.CatalogPath(report.FallbackLocale)
	for _, msg := range report.CheckLibraryMessages(en) {
		errs = append(errs, Problem{File: enPath, Message: msg})
	}
	lines := map[string]func(int) int{}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if strings.ToLower(path.Ext(p)) != ".typ" {
			continue
		}
		src := string(files[p])
		for _, m := range literalKey.FindAllStringSubmatchIndex(src, -1) {
			key := src[m[2]:m[3]]
			if _, ok := en[key]; ok {
				continue
			}
			if lines[p] == nil {
				lines[p] = lineIndex(src)
			}
			errs = append(errs, Problem{File: p, Line: lines[p](m[2]), Message: fmt.Sprintf("the message %q is not in %s", key, enPath)})
		}
	}
	for _, loc := range locales {
		if loc == report.FallbackLocale {
			continue
		}
		file := report.CatalogPath(loc)
		c := catalogs[loc]
		var missing, extra, mismatched []string
		for _, k := range slices.Sorted(maps.Keys(en)) {
			v, ok := c[k]
			switch {
			case !ok:
				missing = append(missing, k)
			case !slices.Equal(report.Placeholders(v), report.Placeholders(en[k])):
				mismatched = append(mismatched, k)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(c)) {
			if _, ok := en[k]; !ok {
				extra = append(extra, k)
			}
		}
		if len(missing) > 0 {
			warnings = append(warnings, Problem{File: file, Message: fmt.Sprintf("%d messages fall back to en: %s", len(missing), listed(missing))})
		}
		if len(extra) > 0 {
			warnings = append(warnings, Problem{File: file, Message: fmt.Sprintf("%d messages are not in en: %s", len(extra), listed(extra))})
		}
		if len(mismatched) > 0 {
			warnings = append(warnings, Problem{File: file, Message: fmt.Sprintf("%d messages use other placeholders than en: %s", len(mismatched), listed(mismatched))})
		}
		if !slices.Contains(configured, loc) {
			warnings = append(warnings, Problem{File: file, Message: "the locale is not configured (reports.locales), so no engagement can use it"})
		}
	}
	return locales, errs, warnings
}

func listed(keys []string) string {
	if len(keys) <= maxListed {
		return strings.Join(keys, ", ")
	}
	return strings.Join(keys[:maxListed], ", ") + ", …"
}
