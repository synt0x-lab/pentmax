package validate

import (
	"strings"
	"testing"
)

func TestLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, in, want string
		ok             bool
	}{
		{"plain", "Kovács Lajos", "Kovács Lajos", true},
		{"trimmed", "  ACME Ltd \t", "ACME Ltd", true},
		{"empty", "   ", "", false},
		{"at max", strings.Repeat("é", 12), strings.Repeat("é", 12), true},
		{"too long in characters", strings.Repeat("é", 13), "", false},
		{"newline", "a\nb", "", false},
		{"tab inside", "a\tb", "", false},
		{"NUL", "a\x00b", "", false},
		{"DEL", "a\x7fb", "", false},
		{"C1 control", "a\u0085b", "", false},
		{"right-to-left override", "invoice\u202efdp.exe", "", false},
		{"isolate", "a\u2067b", "", false},
		{"RLM", "a\u200fb", "", false},
		{"invalid UTF-8", "a\xffb", "", false},
		{"zero-width joiner is allowed", "a\u200db", "a\u200db", true},
	}
	for _, tc := range tests {
		got, ok := Line(tc.in, 1, 12)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s: Line(%q) = %q, %v; want %q, %v", tc.name, tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, in, want string
		ok             bool
	}{
		{"empty", "", "", true},
		{"lines and tabs", "  first\r\n\tsecond\rthird \n", "first\n\tsecond\nthird", true},
		// 21 characters as sent, 20 after CRLF → LF.
		{"length counted after normalization", "ab\r\ncdefghijklmnopqrs", "ab\ncdefghijklmnopqrs", true},
		{"too long", strings.Repeat("x", 21), "", false},
		{"vertical tab", "a\vb", "", false},
		{"escape sequence", "a\x1b[31mb", "", false},
		{"bidi override", "a\u202db", "", false},
		{"invalid UTF-8", "\xc3\x28", "", false},
	}
	for _, tc := range tests {
		got, ok := Text(tc.in, 20)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s: Text(%q) = %q, %v; want %q, %v", tc.name, tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMarkdown(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, in, want string
		ok             bool
	}{
		{"empty", "", "", true},
		{"only white space", " \n\t\r\n  ", "", true},
		{"indented code block first", "    $ id\n    uid=0", "    $ id\n    uid=0", true},
		{"leading blank lines removed", "\n  \r\n    code\n", "    code", true},
		{"trailing white space removed", "text  \n\n\t", "text", true},
		{"line breaks normalized", "a\r\nb\rc", "a\nb\nc", true},
		{"indentation counts", "  " + strings.Repeat("x", 19), "", false},
		{"length after trimming", "\n\n" + strings.Repeat("x", 20) + "\n", strings.Repeat("x", 20), true},
		{"vertical tab", "a\vb", "", false},
		{"bidi override", "a" + string(rune(0x202d)) + "b", "", false},
		{"invalid UTF-8", "\xc3\x28", "", false},
	}
	for _, tc := range tests {
		got, ok := Markdown(tc.in, 20)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s: Markdown(%q) = %q, %v; want %q, %v", tc.name, tc.in, got, ok, tc.want, tc.ok)
		}
		if tc.ok && MarkdownLength(tc.in) != len([]rune(got)) {
			t.Errorf("%s: MarkdownLength(%q) = %d, want %d", tc.name, tc.in, MarkdownLength(tc.in), len([]rune(got)))
		}
	}
}

func TestVisible(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"plain":                        "plain",
		"tab\tand\nnewline":            "tab\tand\nnewline",
		"bell\a esc\x1b":               "bell[U+0007] esc[U+001B]",
		"rlo\u202e lrm\u200e c1\u0085": "rlo[U+202E] lrm[U+200E] c1[U+0085]",
		"emoji 👩\u200d💻 zwj kept":      "emoji 👩\u200d💻 zwj kept",
	} {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, want %q", in, got, want)
		}
	}
}
