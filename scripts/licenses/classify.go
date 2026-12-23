package main

import (
	"embed"
	"slices"
	"strings"
	"unicode"
)

// allowed lists the licenses that third-party code in a release artifact may carry:
// code linked or compiled into a Pentmax binary, a bundled program or
// the web bundle. All are compatible with the AGPL-3.0 of the server; for the
// Apache-2.0 pentmax-cli they are permissive or, for MPL-2.0, file-level copyleft that
// an unmodified dependency satisfies. Anything else needs a review and an entry here
// with a reason.
var allowed = map[string]bool{
	"0BSD":         true,
	"Apache-2.0":   true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"ISC":          true,
	"MIT":          true,
	"MIT-0":        true,
	"MPL-2.0":      true,
	// Rust crates of Typst: the ICU4X crates and their data. A permissive
	// license with a notice requirement, GPL-compatible.
	"Unicode-3.0": true,
	// Rust crates of Typst (bytemuck, libz-rs-sys and others): permissive,
	// GPL-compatible, no notice requirement in binaries.
	"Zlib": true,
	// The notify crate of Typst and github.com/zeebo/blake3 in Caddy. A
	// public-domain dedication with a fallback license; GPL-compatible. Its patent
	// disclaimer (section 4a) grants no patent license, which is accepted for a file
	// watcher (Typst) and a hash function (Caddy) whose authors chose to give them away.
	"CC0-1.0": true,
	// The fonts of the web bundle (Inter, JetBrains Mono). The OFL lets the
	// fonts be bundled and redistributed with any software; they stay
	// separate font files, not combined with code, and keep their license.
	"OFL-1.1": true,
}

// allowedPrograms adds the licenses of programs that are shipped next to Pentmax
// and run as separate processes, never linked with it (aggregation in the sense of
// the GPL). Only a reviewed manifest entry can name one (components.go).
var allowedPrograms = map[string]bool{
	// Pandoc in the renderer image: its source is offered as the
	// GPL requires (deploy/licenses/pandoc/SOURCE-OFFER.md).
	"GPL-2.0-or-later": true,
}

// allowedContent adds the licenses of content (not code) shipped in an image, such as
// checklists and word lists; the licenses of code are allowed for content too.
var allowedContent = map[string]bool{
	// The built-in OWASP checklists.
	"CC-BY-SA-4.0": true,
	// The extract of the MITRE CWE List (internal/cwe): the CWE Terms of Use
	// allow any use, also commercial, if copies carry MITRE's copyright
	// designation and the license. No SPDX identifier exists.
	"LicenseRef-MITRE-CWE": true,
}

// allowedFor reports whether a component of the kind may carry the license. A
// license with an exception ("Apache-2.0 WITH LLVM-exception") counts as its base:
// SPDX exceptions only add permissions.
func allowedFor(kind, id string) bool {
	id, _, _ = strings.Cut(id, " WITH ")
	switch kind {
	case kindContent:
		return allowed[id] || allowedContent[id]
	case kindProgram:
		return allowed[id] || allowedPrograms[id]
	default:
		return allowed[id]
	}
}

//go:embed texts/*.txt
var texts embed.FS

// genericText returns the generic text of a license for a crate that ships none,
// or "" when there is none.
func genericText(id string) string {
	id, _, _ = strings.Cut(id, " WITH ")
	b, err := texts.ReadFile("texts/" + id + ".txt")
	if err != nil {
		return ""
	}
	return string(b)
}

const mpl = "mozilla public license"

// rule recognizes one license by phrases of its text after normalization. A text
// matches when it contains every phrase of all and none of none.
type rule struct {
	id   string
	all  []string
	none []string
}

// rules are checked in order and every match is reported, so that a file holding two
// licenses (dual licensing) yields both. The phrases are taken from the license texts
// themselves (operative sentences, not titles alone, where a title would also match a
// mere reference). Copyleft licenses come first and are never allowed.
//
// The GNU licenses mention each other (the GPL-2.0 recommends the Library GPL, the
// GPL-3.0 names the Affero GPL in section 13, the MPL-2.0 names all of them as
// "Secondary Licenses"), so they are recognized by a sentence of their own preamble,
// not by their names. A file that only names a GNU license is not recognized, which
// fails the check as well.
var rules = []rule{
	{id: "AGPL-3.0", all: []string{"gnu affero general public license is a free copyleft license for software"}},
	{id: "LGPL", all: []string{"incorporates the terms and conditions of version 3 of the gnu general public license"}},
	{id: "LGPL", all: []string{"the lesser general public license applies to some specially designated software"}},
	{id: "LGPL", all: []string{"the library general public license applies to some specially designated"}},
	{id: "GPL", all: []string{"gnu general public license is a free copyleft license for software"}},
	{id: "GPL", all: []string{"by contrast the gnu general public license is intended to guarantee your freedom"}},
	{id: "SSPL", all: []string{"server side public license"}},
	{id: "MPL-2.0", all: []string{mpl, "version 2 0"}},
	{id: "Apache-2.0", all: []string{"apache license", "version 2 0", "terms and conditions for use reproduction and distribution"}},
	{id: "MIT", all: []string{
		"permission is hereby granted free of charge to any person obtaining a copy",
		"the above copyright notice and this permission notice shall be included in all copies",
	}},
	// The OFL's own grant reads like MIT's, of "the Font Software".
	{id: "OFL-1.1", all: []string{"sil open font license", "version 1 1", "permission is hereby granted free of charge to any person obtaining a copy of the font software"}},
	{id: "MIT-0", all: []string{"permission is hereby granted free of charge to any person obtaining a copy"}, none: []string{
		"the above copyright notice and this permission notice shall be included in all copies",
		"sil open font license",
	}},
	{id: "ISC", all: []string{
		"permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted",
		"provided that the above copyright notice and this permission notice appear in all copies",
	}},
	{id: "0BSD", all: []string{"permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted"}, none: []string{
		"provided that the above copyright notice and this permission notice appear in all copies",
	}},
	{id: "CC0-1.0", all: []string{"cc0 1 0 universal", "statement of purpose", "waiver"}},
	{id: "BSD-4-Clause", all: []string{"redistribution and use in source and binary forms", "all advertising materials mentioning features or use of this software"}},
	{id: "BSD-3-Clause", all: []string{"redistribution and use in source and binary forms", "may be used to endorse or promote products derived from this software"}, none: []string{
		"all advertising materials mentioning features or use of this software",
	}},
	{id: "BSD-2-Clause", all: []string{"redistribution and use in source and binary forms"}, none: []string{
		"may be used to endorse or promote products derived from this software",
		"all advertising materials mentioning features or use of this software",
	}},
}

// classify returns the licenses recognized in a license file, sorted. An empty result
// means the text is not recognized.
func classify(text string) []string {
	norm := normalize(text)
	var ids []string
	for _, r := range rules {
		if matches(norm, r) && !slices.Contains(ids, r.id) {
			ids = append(ids, r.id)
		}
	}
	slices.Sort(ids)
	return ids
}

func matches(norm string, r rule) bool {
	for _, p := range r.all {
		if !strings.Contains(norm, p) {
			return false
		}
	}
	for _, p := range r.none {
		if strings.Contains(norm, p) {
			return false
		}
	}
	return true
}

// normalize lower-cases the text and reduces it to words separated by single spaces,
// so that line breaks, indentation, punctuation, Markdown and comment markers do not
// matter ("and/or" becomes "and or", "2.0" becomes "2 0").
func normalize(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	space := true
	for _, r := range strings.ToLower(text) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}
