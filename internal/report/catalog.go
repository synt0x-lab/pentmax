package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Message catalogs: i18n/<locale>.json in a template, a flat
// JSON object of message keys to texts with {name} placeholders.
const (
	// CatalogDir holds a template's catalogs.
	CatalogDir = "i18n"
	// FallbackLocale is the locale every template has a catalog for; keys
	// missing in another locale come from it.
	FallbackLocale = "en"
	// CatalogFile is the resolved catalog in a bundle (pentmax/i18n.typ
	// reads it).
	CatalogFile = LibraryDir + "/catalog.json"
	// I18nFile is the pentmax message and formatting library.
	I18nFile = LibraryDir + "/i18n.typ"
	// MaxMessages bounds the messages of one catalog.
	MaxMessages = 5000
	// MaxMessageLength bounds one message, in characters.
	MaxMessageLength = 10000
	// maxKeyLength bounds a message key.
	maxKeyLength = 128
)

var (
	keyPattern         = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)*$`)
	placeholderPattern = regexp.MustCompile(`\{([a-z0-9_]+)\}`)
)

// libraryMessages are the messages of the pentmax library with their
// English text: every template's en catalog must define them.
var libraryMessages = map[string]string{
	"pentmax.date":                       "{month_name} {day}, {year}",
	"pentmax.datetime":                   "{month_name} {day}, {year}, {hour}:{minute} UTC",
	"pentmax.decimal_separator":          ".",
	"pentmax.evidence.reference":         "[evidence {number}: {text}]",
	"pentmax.evidence.missing":           "[evidence {number}: {file} — not shown ({reason})]",
	"pentmax.evidence.reason.not_image":  "not an image",
	"pentmax.evidence.reason.too_large":  "too large",
	"pentmax.evidence.reason.unreadable": "unreadable",
	"pentmax.month.1":                    "January",
	"pentmax.month.2":                    "February",
	"pentmax.month.3":                    "March",
	"pentmax.month.4":                    "April",
	"pentmax.month.5":                    "May",
	"pentmax.month.6":                    "June",
	"pentmax.month.7":                    "July",
	"pentmax.month.8":                    "August",
	"pentmax.month.9":                    "September",
	"pentmax.month.10":                   "October",
	"pentmax.month.11":                   "November",
	"pentmax.month.12":                   "December",
}

// libraryArguments are the placeholders a library message may use; the
// library passes exactly these.
var libraryArguments = map[string][]string{
	"pentmax.date":               {"day", "month", "month_name", "year", "hour", "minute"},
	"pentmax.datetime":           {"day", "month", "month_name", "year", "hour", "minute"},
	"pentmax.evidence.reference": {"number", "text"},
	"pentmax.evidence.missing":   {"number", "file", "reason"},
}

// CatalogPath returns the path of locale's catalog in a template.
func CatalogPath(locale string) string { return CatalogDir + "/" + locale + ".json" }

// Placeholders returns the distinct placeholder names of a message, sorted.
func Placeholders(msg string) []string {
	var out []string
	for _, m := range placeholderPattern.FindAllStringSubmatch(msg, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	slices.Sort(out)
	return out
}

// ParseCatalog parses a catalog: a JSON object of keys to strings, nothing
// else. Duplicate keys, invalid keys, control and bidirectional formatting
// characters (other than newline and tab) and oversized messages are
// refused.
func ParseCatalog(b []byte) (map[string]string, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]string{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("malformed JSON: %w", err)
		}
		key, _ := tok.(string)
		if len(key) > maxKeyLength || !keyPattern.MatchString(key) {
			return nil, fmt.Errorf("invalid key %q: use lowercase words, digits and _, separated by dots", key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("key %q appears twice", key)
		}
		tok, err = dec.Token()
		if err != nil {
			return nil, fmt.Errorf("malformed JSON: %w", err)
		}
		msg, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("the value of %q is not a string", key)
		}
		if utf8.RuneCountInString(msg) > MaxMessageLength {
			return nil, fmt.Errorf("the message %q is longer than %d characters", key, MaxMessageLength)
		}
		if i := strings.IndexFunc(msg, validate.ForbiddenInText); i >= 0 {
			r, _ := utf8.DecodeRuneInString(msg[i:])
			return nil, fmt.Errorf("the message %q contains the control character U+%04X", key, r)
		}
		out[key] = msg
		if len(out) > MaxMessages {
			return nil, fmt.Errorf("more than %d messages", MaxMessages)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("malformed JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON object")
	}
	return out, nil
}

// LibraryMessages returns the messages the pentmax library uses, with their
// English text (for template authors and tests).
func LibraryMessages() map[string]string { return maps.Clone(libraryMessages) }

// CheckLibraryMessages reports what an en catalog lacks for the pentmax
// library: missing pentmax.* messages and placeholders the library does not
// pass.
func CheckLibraryMessages(en map[string]string) []string {
	var problems []string
	for _, k := range slices.Sorted(maps.Keys(libraryMessages)) {
		if _, ok := en[k]; !ok {
			problems = append(problems, fmt.Sprintf("the message %q of the pentmax library is missing", k))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(en)) {
		if !strings.HasPrefix(k, LibraryDir+".") {
			continue
		}
		if _, ok := libraryMessages[k]; !ok {
			problems = append(problems, fmt.Sprintf("%q is not a message of the pentmax library (pentmax.* is reserved)", k))
			continue
		}
		for _, p := range Placeholders(en[k]) {
			if !slices.Contains(libraryArguments[k], p) {
				problems = append(problems, fmt.Sprintf("the message %q uses {%s}, which the library does not pass", k, p))
			}
		}
	}
	return problems
}

// catalogJSON is CatalogFile.
type catalogJSON struct {
	Locale   string            `json:"locale"`
	Messages map[string]string `json:"messages"`
}

// ResolveCatalog builds CatalogFile for locale from a template's files: each
// key from the locale's catalog, else from the en catalog. It returns the
// keys taken from en (all of them when the template has no catalog for
// locale). The en catalog is required.
func ResolveCatalog(files map[string][]byte, locale string) ([]byte, []string, error) {
	msgs, fallback, err := resolveMessages(files, locale)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(catalogJSON{Locale: locale, Messages: msgs}); err != nil {
		return nil, nil, fmt.Errorf("encoding the catalog: %w", err)
	}
	return buf.Bytes(), fallback, nil
}

// resolveMessages returns the messages of ResolveCatalog and the keys taken
// from en.
func resolveMessages(files map[string][]byte, locale string) (map[string]string, []string, error) {
	enFile, ok := files[CatalogPath(FallbackLocale)]
	if !ok {
		return nil, nil, &TemplateError{Detail: "no " + CatalogPath(FallbackLocale)}
	}
	en, err := ParseCatalog(enFile)
	if err != nil {
		return nil, nil, &TemplateError{Detail: CatalogPath(FallbackLocale) + ": " + err.Error()}
	}
	msgs := maps.Clone(en)
	var fallback []string
	if locale != FallbackLocale {
		own := map[string]string{}
		if b, ok := files[CatalogPath(locale)]; ok {
			if own, err = ParseCatalog(b); err != nil {
				return nil, nil, &TemplateError{Detail: CatalogPath(locale) + ": " + err.Error()}
			}
		}
		for k := range en {
			if v, ok := own[k]; ok {
				msgs[k] = v
			} else {
				fallback = append(fallback, k)
			}
		}
		// Keys only the locale has are kept: the template may use them.
		for k, v := range own {
			if _, ok := en[k]; !ok {
				msgs[k] = v
			}
		}
	}
	slices.Sort(fallback)
	return msgs, fallback, nil
}
