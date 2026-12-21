// Package validate normalizes and checks free-text input that is stored and
// shown to other users (names, titles, notes).
//
// Rules:
//   - valid UTF-8, leading and trailing white space removed (Markdown keeps
//     the indentation of its first line);
//   - lengths in characters (Unicode code points), like JSON Schema;
//   - no control characters; multi-line text may contain line breaks and
//     tabs, and CRLF/CR are stored as LF;
//   - no bidirectional formatting characters (U+202A–U+202E,
//     U+2066–U+2069, U+200E, U+200F): they can make text display
//     differently from what it contains ("Trojan Source", CVE-2021-42574),
//     in the UI and in reports.
//
// Unicode normalization (NFC) is not applied: the values are shown, not
// compared, and the standard library has no normalizer.
package validate

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Line returns s trimmed if it is a single line of minLen to maxLen
// characters without control or bidirectional formatting characters.
func Line(s string, minLen, maxLen int) (string, bool) {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) || strings.IndexFunc(s, forbiddenInLine) >= 0 {
		return "", false
	}
	if n := utf8.RuneCountInString(s); n < minLen || n > maxLen {
		return "", false
	}
	return s, true
}

// Text returns s trimmed, with line breaks normalized to LF, if it has at
// most maxLen characters and no control characters other than line breaks
// and tabs, and no bidirectional formatting characters. Empty text is valid.
func Text(s string, maxLen int) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if strings.IndexFunc(s, forbiddenInText) >= 0 || utf8.RuneCountInString(s) > maxLen {
		return "", false
	}
	return s, true
}

// Markdown is Text for Markdown source, where leading white space is
// meaningful (an indented first line is a code block). It removes leading
// blank lines and trailing white space only; the other rules are those of
// Text.
func Markdown(s string, maxLen int) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	s = trimMarkdown(s)
	if strings.IndexFunc(s, forbiddenInText) >= 0 || utf8.RuneCountInString(s) > maxLen {
		return "", false
	}
	return s, true
}

// MarkdownLength returns the length in characters that Markdown checks
// against its limit, so callers can tell a too long value from an invalid
// one.
func MarkdownLength(s string) int {
	return utf8.RuneCountInString(trimMarkdown(s))
}

func trimMarkdown(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimRightFunc(s, unicode.IsSpace)
	for {
		line, rest, found := strings.Cut(s, "\n")
		if !found || strings.TrimSpace(line) != "" {
			return s
		}
		s = rest
	}
}

// Phone returns s trimmed if it is a phone number of at most maxLen
// characters (empty is valid). Numbers are free-form but limited to what
// numbers, extensions and separators need, e.g. "+36 1 234 5678 ext. 12".
func Phone(s string, maxLen int) (string, bool) {
	s, ok := Line(s, 0, maxLen)
	if !ok || strings.IndexFunc(s, notPhoneRune) >= 0 {
		return "", false
	}
	return s, true
}

func notPhoneRune(r rune) bool {
	switch {
	case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		return false
	default:
		return !strings.ContainsRune(" +()-./#*", r)
	}
}

func forbiddenInLine(r rune) bool {
	return unicode.IsControl(r) || isBidiControl(r)
}

// ForbiddenInText reports the characters Text and Markdown refuse: control
// characters other than newline and tab, and bidirectional formatting
// characters. Reports show them as code points.
func ForbiddenInText(r rune) bool { return forbiddenInText(r) }

func forbiddenInText(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return forbiddenInLine(r)
}

// isBidiControl reports the explicit directional formatting characters of
// Unicode Standard Annex #9 and the implicit marks LRM and RLM.
func isBidiControl(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E: // LRE, RLE, PDF, LRO, RLO
		return true
	case r >= 0x2066 && r <= 0x2069: // LRI, RLI, FSI, PDI
		return true
	case r == 0x200E || r == 0x200F: // LRM, RLM
		return true
	default:
		return false
	}
}
