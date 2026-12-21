package checklist

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// builtinFS holds the pinned source files of the built-in templates,
// byte for byte as published by OWASP, and the license
// they are distributed under. builtin/NOTICE.md names every file's origin.
//
//go:embed builtin
var builtinFS embed.FS

// The license of every built-in template's content.
const (
	builtinLicense    = "CC BY-SA 4.0"
	builtinLicenseURL = "https://creativecommons.org/licenses/by-sa/4.0/"
)

// MaxBuiltins bounds the built-in templates a release may ship; they do
// not count against MaxTemplates.
const MaxBuiltins = 20

// Source names where a built-in template's content comes from.
type Source struct {
	Name       string
	Version    string
	URL        string
	License    string
	LicenseURL string
}

// Builtin is a template shipped with Pentmax. Key identifies it across
// releases; a release with a newer source version keeps the key and
// replaces the content.
type Builtin struct {
	Key         string
	Name        string
	Description string
	Source      Source
	Content     Content
}

// The pinned sources (builtin/NOTICE.md).
const (
	wstgFile    = "builtin/wstg-checklist.json"
	wstgVersion = "latest, commit 0664c68 (2026-11-27)"
	wstgURL     = "https://github.com/OWASP/wstg/blob/0664c683870fb6fb12bdf3e23e9c593b838a4ff6/checklists/checklist.json"

	asvsFile    = "builtin/asvs-5.0.0.flat.json"
	asvsVersion = "5.0.0"
	asvsURL     = "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0"
	// asvsChapterURL is the chapter file of a requirement at the pinned tag.
	asvsChapterURL = "https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/"

	masvsFile    = "builtin/masvs-2.1.0.yaml"
	masvsVersion = "2.1.0"
	masvsURL     = "https://github.com/OWASP/masvs/releases/tag/v2.1.0"
	// masvsControlURL is the page of a control, which also lists the MASTG
	// tests and weaknesses that belong to it.
	masvsControlURL = "https://mas.owasp.org/MASVS/controls/"
)

// asvsChapterFiles maps the ASVS 5.0.0 chapters to their files at the tag.
var asvsChapterFiles = map[string]string{
	"V1":  "0x10-V1-Encoding-and-Sanitization.md",
	"V2":  "0x11-V2-Validation-and-Business-Logic.md",
	"V3":  "0x12-V3-Web-Frontend-Security.md",
	"V4":  "0x13-V4-API-and-Web-Service.md",
	"V5":  "0x14-V5-File-Handling.md",
	"V6":  "0x15-V6-Authentication.md",
	"V7":  "0x16-V7-Session-Management.md",
	"V8":  "0x17-V8-Authorization.md",
	"V9":  "0x18-V9-Self-contained-Tokens.md",
	"V10": "0x19-V10-OAuth-and-OIDC.md",
	"V11": "0x20-V11-Cryptography.md",
	"V12": "0x21-V12-Secure-Communication.md",
	"V13": "0x22-V13-Configuration.md",
	"V14": "0x23-V14-Data-Protection.md",
	"V15": "0x24-V15-Secure-Coding-and-Architecture.md",
	"V16": "0x25-V16-Security-Logging-and-Error-Handling.md",
	"V17": "0x26-V17-WebRTC.md",
}

// attribution is the notice CC BY-SA 4.0 section 3(a) asks for: creator,
// license, disclaimer, link to the material, and that it was adapted.
func attribution(what, adapted string, src Source) string {
	return what + " © OWASP Foundation and the project's contributors, " +
		"licensed under " + src.License + " (" + src.LicenseURL + ") and provided as-is, without warranties. " +
		"Source: " + src.URL + ". Adapted for Pentmax: " + adapted + " " +
		"This adaptation is licensed under " + src.License + " as well."
}

// Builtins returns the built-in templates in a fixed order. It fails only
// if the embedded sources cannot be read, which the tests rule out.
func Builtins() ([]Builtin, error) {
	wstg, err := wstgBuiltin()
	if err != nil {
		return nil, fmt.Errorf("OWASP WSTG: %w", err)
	}
	asvs, err := asvsBuiltins()
	if err != nil {
		return nil, fmt.Errorf("OWASP ASVS: %w", err)
	}
	masvs, err := masvsBuiltin()
	if err != nil {
		return nil, fmt.Errorf("OWASP MASVS: %w", err)
	}
	out := append([]Builtin{wstg}, asvs...)
	return append(out, masvs), nil
}

func source(name, version, url string) Source {
	return Source{Name: name, Version: version, URL: url, License: builtinLicense, LicenseURL: builtinLicenseURL}
}

// wstgChecklist is checklists/checklist.json of the WSTG repository. The
// categories are an object whose key order is the guide's order, so they
// are read token by token.
type wstgCategory struct {
	ID    string `json:"id"`
	Tests []struct {
		Name       string   `json:"name"`
		ID         string   `json:"id"`
		Reference  string   `json:"reference"`
		Objectives []string `json:"objectives"`
	} `json:"tests"`
}

type namedCategory struct {
	Name string
	wstgCategory
}

func readWSTG() ([]namedCategory, error) {
	b, err := builtinFS.ReadFile(wstgFile)
	if err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return nil, err
	}
	raw, ok := top["categories"]
	if !ok || len(top) != 1 {
		return nil, errors.New(`the file must hold only "categories"`)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("the categories are not an object")
	}
	var out []namedCategory
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		name, _ := t.(string)
		var c wstgCategory
		if err := d.Decode(&c); err != nil {
			return nil, fmt.Errorf("category %q: %w", name, err)
		}
		out = append(out, namedCategory{Name: name, wstgCategory: c})
	}
	return out, nil
}

func wstgBuiltin() (Builtin, error) {
	cats, err := readWSTG()
	if err != nil {
		return Builtin{}, err
	}
	src := source("OWASP Web Security Testing Guide (WSTG)", wstgVersion, wstgURL)
	b := Builtin{
		Key:  "owasp-wstg",
		Name: "OWASP WSTG – web application tests",
		Description: attribution("The test cases of the OWASP Web Security Testing Guide, "+wstgVersion+".",
			"one section per category, one item per test, its objectives and a link to the test as guidance.", src),
		Source: src,
	}
	for _, c := range cats {
		sec := Section{Title: c.Name}
		for _, t := range c.Tests {
			if !strings.HasPrefix(t.Reference, "https://") {
				return Builtin{}, fmt.Errorf("%s: the reference is not an https link", t.ID)
			}
			var g strings.Builder
			g.WriteString("**Objectives**\n\n")
			for _, o := range t.Objectives {
				g.WriteString("- " + strings.TrimSpace(o) + "\n")
			}
			g.WriteString("\n[" + t.ID + " in the OWASP WSTG](" + t.Reference + ")")
			sec.Items = append(sec.Items, Item{Title: t.Name, Ref: t.ID, Guidance: g.String()})
		}
		b.Content.Sections = append(b.Content.Sections, sec)
	}
	return b, nil
}

// asvsRequirement is one row of the ASVS flat JSON export.
type asvsRequirement struct {
	ChapterID   string `json:"chapter_id"`
	ChapterName string `json:"chapter_name"`
	SectionID   string `json:"section_id"`
	SectionName string `json:"section_name"`
	ID          string `json:"req_id"`
	Description string `json:"req_description"`
	Level       string `json:"L"`
}

func readASVS() ([]asvsRequirement, error) {
	b, err := builtinFS.ReadFile(asvsFile)
	if err != nil {
		return nil, err
	}
	var f struct {
		Requirements []asvsRequirement `json:"requirements"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return nil, err
	}
	return f.Requirements, nil
}

// asvsBuiltins returns one template per level; each holds the requirements
// of its level and the levels below, as ASVS defines the levels.
func asvsBuiltins() ([]Builtin, error) {
	reqs, err := readASVS()
	if err != nil {
		return nil, err
	}
	src := source("OWASP Application Security Verification Standard (ASVS)", asvsVersion, asvsURL)
	names := [...]string{"", "Level 1", "Level 2 (levels 1 and 2)", "Level 3 (all requirements)"}
	out := make([]Builtin, 0, 3)
	for level := 1; level <= 3; level++ {
		b := Builtin{
			Key:  fmt.Sprintf("owasp-asvs-5-l%d", level),
			Name: "OWASP ASVS " + asvsVersion + " – " + names[level],
			Description: attribution(fmt.Sprintf("The requirements of the OWASP Application Security Verification Standard %s up to level %d.",
				asvsVersion, level),
				"one section per chapter, one item per requirement; requirements longer than an item title are "+
					"shortened in the title and given in full in the guidance, with their section, level and a link to the chapter.", src),
			Source: src,
		}
		for _, r := range reqs {
			if len(r.Level) != 1 || r.Level[0] < '1' || r.Level[0] > '3' {
				return nil, fmt.Errorf("%s: unknown level %q", r.ID, r.Level)
			}
			lv := int(r.Level[0] - '0')
			if lv > level {
				continue
			}
			file, ok := asvsChapterFiles[r.ChapterID]
			if !ok {
				return nil, fmt.Errorf("%s: unknown chapter %s", r.ID, r.ChapterID)
			}
			title := r.ChapterID + " " + r.ChapterName
			if n := len(b.Content.Sections); n == 0 || b.Content.Sections[n-1].Title != title {
				b.Content.Sections = append(b.Content.Sections, Section{Title: title})
			}
			text := strings.TrimSpace(r.Description)
			short, cut := shorten(text, MaxItemTitle)
			var g strings.Builder
			if cut {
				g.WriteString(text + "\n\n")
			}
			g.WriteString("**Section:** " + r.SectionID + " " + r.SectionName + " · **Level:** " + r.Level + "\n\n")
			g.WriteString("[" + r.ChapterID + " " + r.ChapterName + " in ASVS " + asvsVersion + "](" + asvsChapterURL + file + ")")
			sec := &b.Content.Sections[len(b.Content.Sections)-1]
			sec.Items = append(sec.Items, Item{Title: short, Ref: r.ID, Guidance: g.String()})
		}
		out = append(out, b)
	}
	return out, nil
}

// shorten cuts s to at most maxRunes runes at a word boundary and marks
// the cut with an ellipsis; cut reports whether it did.
func shorten(s string, maxRunes int) (out string, cut bool) {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s, false
	}
	r := []rune(s)[:maxRunes-1]
	if i := strings.LastIndexByte(string(r), ' '); i > 0 {
		return strings.TrimRight(string(r)[:i], " ,;:") + "…", true
	}
	return string(r) + "…", true
}

// masvsFile is the OWASP_MASVS.yaml release asset.
type masvsDocument struct {
	Metadata struct {
		Title   string `yaml:"title"`
		Remarks string `yaml:"remarks"`
		Version string `yaml:"version"`
	} `yaml:"metadata"`
	Groups []struct {
		ID          string `yaml:"id"`
		Index       int    `yaml:"index"`
		Title       string `yaml:"title"`
		Description string `yaml:"description"`
		Controls    []struct {
			ID          string `yaml:"id"`
			Statement   string `yaml:"statement"`
			Description string `yaml:"description"`
		} `yaml:"controls"`
	} `yaml:"groups"`
}

func readMASVS() (masvsDocument, error) {
	var doc masvsDocument
	b, err := builtinFS.ReadFile(masvsFile)
	if err != nil {
		return doc, err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&doc); err != nil {
		return doc, err
	}
	if doc.Metadata.Version != "v"+masvsVersion {
		return doc, fmt.Errorf("the file is version %q", doc.Metadata.Version)
	}
	return doc, nil
}

func masvsBuiltin() (Builtin, error) {
	doc, err := readMASVS()
	if err != nil {
		return Builtin{}, err
	}
	src := source("OWASP Mobile Application Security Verification Standard (MASVS)", masvsVersion, masvsURL)
	b := Builtin{
		Key:  "owasp-masvs-2",
		Name: "OWASP MASVS " + masvsVersion + " – mobile application controls",
		Description: attribution("The controls of the OWASP Mobile Application Security Verification Standard "+masvsVersion+".",
			"one section per control group, one item per control, its description and a link to the control's page, "+
				"which lists the OWASP MASTG tests for it, as guidance.", src),
		Source: src,
	}
	for _, g := range doc.Groups {
		sec := Section{Title: g.ID + " " + g.Title}
		for _, c := range g.Controls {
			guidance := strings.TrimSpace(c.Description) + "\n\n[" + c.ID + " and its MASTG tests](" + masvsControlURL + c.ID + "/)"
			sec.Items = append(sec.Items, Item{Title: strings.TrimSpace(c.Statement), Ref: c.ID, Guidance: guidance})
		}
		b.Content.Sections = append(b.Content.Sections, sec)
	}
	return b, nil
}
