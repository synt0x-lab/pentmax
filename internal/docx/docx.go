// Package docx checks Office Open XML word-processing documents:
// the reference documents templates bring for their DOCX output, and every
// DOCX the renderer produces before pentmax stores it.
//
// A DOCX is a ZIP of XML parts. Besides text it can carry things that act
// when the document is opened: macros, ActiveX controls, embedded OLE
// objects, chunks of foreign formats, fields that include other files or
// run DDE, and relationships to external targets (a remote template, a
// linked image that reports the reader's address). Check refuses all of
// them, and checks the structure Word needs to open a document without a
// repair prompt: well-formed parts, a content type for every part and
// internal relationships that resolve.
//
// The checks are structural and deliberately strict. They do not replace
// a validation against the OOXML schemas, which needs a toolchain this
// project does not ship.
package docx

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"
)

// Limits of a document.
const (
	// MaxParts bounds the parts (ZIP entries) of a document.
	MaxParts = 1000
	// MaxPartBytes bounds one part, uncompressed.
	MaxPartBytes = 64 << 20
	// MaxTotalBytes bounds all parts together, uncompressed.
	MaxTotalBytes = 256 << 20
	// MaxRatio bounds how much a part may expand (uncompressed /
	// compressed) once it is larger than ratioFloor: the mark of a ZIP bomb.
	MaxRatio   = 200
	ratioFloor = 1 << 20
	// maxXMLDepth bounds the nesting of elements in a part.
	maxXMLDepth = 256
)

// Mode says what a document is checked as.
type Mode int

const (
	// Reference is a template's reference document; it must have styles.
	Reference Mode = iota
	// Output is a rendered report.
	Output
)

// Error lists the problems of a document.
type Error struct {
	Problems []string
}

func (e *Error) Error() string { return "docx: " + strings.Join(e.Problems, "; ") }

// Problems returns the problems of err if it is an *Error.
func Problems(err error) []string {
	var e *Error
	if errors.As(err, &e) {
		return e.Problems
	}
	return nil
}

// Namespaces and relationship types the checks look for.
const (
	nsW   = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
	nsRel = "http://schemas.openxmlformats.org/package/2006/relationships"

	relOfficeDocument = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
	relHyperlink      = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
)

// forbiddenRelTypes are relationship types (by their last path segment,
// so the strict and transitional namespaces both match) that pentmax never
// accepts, internal or external.
var forbiddenRelTypes = map[string]string{
	"vbaProject":            "a macro project",
	"wordVbaData":           "macro data",
	"oleObject":             "an embedded OLE object",
	"package":               "an embedded package",
	"control":               "an ActiveX control",
	"activeXControl":        "an ActiveX control",
	"activeXControlBinary":  "an ActiveX control",
	"aFChunk":               "an alternative format chunk (altChunk)",
	"attachedTemplate":      "an attached template",
	"subDocument":           "a subdocument",
	"frame":                 "a frame",
	"mailMergeSource":       "a mail merge data source",
	"mailMergeHeaderSource": "a mail merge data source",
	"recipientData":         "mail merge recipient data",
	"customization":         "Word customizations (keyboard and toolbar macros)",
	"ui/extensibility":      "a custom ribbon",
	"extensibility":         "a custom ribbon",
}

// forbiddenContentTypes are content types (by substring) of parts that are
// refused: macro-enabled documents and the parts above.
var forbiddenContentTypes = []string{"macroEnabled", "vbaProject", "vbaData", "activeX", "oleObject", "ms-office.vbaProject"}

// forbiddenElements are WordprocessingML elements that pull in foreign
// content or data sources.
var forbiddenElements = map[string]string{
	"altChunk":         "an alternative format chunk (altChunk)",
	"subDoc":           "a subdocument",
	"object":           "an embedded object",
	"control":          "an ActiveX control",
	"attachedTemplate": "an attached template",
	"mailMerge":        "mail merge settings",
	"frameset":         "a frameset",
}

// allowedFields are the field codes a document may use: page numbers,
// dates, document properties, references within the document and tables of
// contents. Everything else (INCLUDETEXT, INCLUDEPICTURE, LINK, DDE,
// DDEAUTO, IMPORT, DATABASE, HYPERLINK to anything, macros …) is refused.
var allowedFields = []string{
	"PAGE", "NUMPAGES", "SECTION", "SECTIONPAGES", "DATE", "TIME", "CREATEDATE", "SAVEDATE", "PRINTDATE",
	"TITLE", "SUBJECT", "AUTHOR", "STYLEREF", "TOC", "PAGEREF", "REF", "SEQ", "NOTEREF",
}

// Check checks a document in mode m.
func Check(b []byte, m Mode) error {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return &Error{Problems: []string{"not a ZIP archive"}}
	}
	c := checker{mode: m, parts: map[string][]byte{}}
	if err := c.read(zr); err != nil {
		return err
	}
	c.structure()
	for _, name := range slices.Sorted(maps.Keys(c.parts)) {
		c.part(name)
	}
	if len(c.problems) > 0 {
		return &Error{Problems: c.problems}
	}
	return nil
}

type checker struct {
	mode     Mode
	parts    map[string][]byte
	problems []string
}

func (c *checker) problem(format string, args ...any) {
	if len(c.problems) < 50 {
		c.problems = append(c.problems, fmt.Sprintf(format, args...))
	}
}

// read unpacks the parts, refusing unsafe names, duplicates, encryption
// and expansion beyond the limits. Sizes are measured, not taken from the
// headers.
func (c *checker) read(zr *zip.Reader) error {
	if len(zr.File) > MaxParts {
		return &Error{Problems: []string{fmt.Sprintf("more than %d parts", MaxParts)}}
	}
	var total int64
	seen := map[string]bool{}
	for _, f := range zr.File {
		name := f.Name
		switch {
		case strings.HasSuffix(name, "/"):
			continue // a directory entry
		case name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) || strings.Contains(name, "\x00") ||
			slices.Contains(strings.Split(name, "/"), "..") || slices.Contains(strings.Split(name, "/"), "."):
			return &Error{Problems: []string{fmt.Sprintf("unsafe part name %q", name)}}
		case f.Flags&0x1 != 0:
			return &Error{Problems: []string{fmt.Sprintf("the part %q is encrypted", name)}}
		}
		key := strings.ToLower(name) // part names are case-insensitive (OPC)
		if seen[key] {
			return &Error{Problems: []string{fmt.Sprintf("the part %q appears twice", name)}}
		}
		seen[key] = true
		r, err := f.Open()
		if err != nil {
			return &Error{Problems: []string{fmt.Sprintf("the part %q cannot be read", name)}}
		}
		content, err := io.ReadAll(io.LimitReader(r, MaxPartBytes+1))
		_ = r.Close()
		switch {
		case err != nil:
			return &Error{Problems: []string{fmt.Sprintf("the part %q is corrupt", name)}}
		case len(content) > MaxPartBytes:
			return &Error{Problems: []string{fmt.Sprintf("the part %q is larger than %d bytes", name, MaxPartBytes)}}
		case int64(len(content)) > ratioFloor && f.CompressedSize64 > 0 && uint64(len(content))/f.CompressedSize64 > MaxRatio:
			return &Error{Problems: []string{fmt.Sprintf("the part %q expands more than %d times", name, MaxRatio)}}
		}
		total += int64(len(content))
		if total > MaxTotalBytes {
			return &Error{Problems: []string{fmt.Sprintf("the parts are larger than %d bytes together", MaxTotalBytes)}}
		}
		c.parts[name] = content
	}
	return nil
}

// structure checks the package: content types for every part, a main
// document, and internal relationships that resolve.
func (c *checker) structure() {
	ct, ok := c.parts["[Content_Types].xml"]
	if !ok {
		c.problem("no [Content_Types].xml")
		return
	}
	var types struct {
		Defaults []struct {
			Extension   string `xml:"Extension,attr"`
			ContentType string `xml:"ContentType,attr"`
		} `xml:"Default"`
		Overrides []struct {
			PartName    string `xml:"PartName,attr"`
			ContentType string `xml:"ContentType,attr"`
		} `xml:"Override"`
	}
	if err := xml.Unmarshal(ct, &types); err != nil {
		c.problem("[Content_Types].xml is not well-formed")
		return
	}
	byExt, byPart := map[string]string{}, map[string]string{}
	for _, d := range types.Defaults {
		byExt[strings.ToLower(d.Extension)] = d.ContentType
	}
	for _, o := range types.Overrides {
		byPart[strings.ToLower(strings.TrimPrefix(o.PartName, "/"))] = o.ContentType
	}
	for name := range c.parts {
		if name == "[Content_Types].xml" {
			continue
		}
		t, ok := byPart[strings.ToLower(name)]
		if !ok {
			t, ok = byExt[strings.ToLower(strings.TrimPrefix(path.Ext(name), "."))]
		}
		if !ok {
			c.problem("the part %q has no content type", name)
			continue
		}
		for _, bad := range forbiddenContentTypes {
			if strings.Contains(t, bad) {
				c.problem("the part %q has the content type %q (macros or embedded objects)", name, t)
			}
		}
	}
	for _, t := range byPart {
		for _, bad := range forbiddenContentTypes {
			if strings.Contains(t, bad) {
				c.problem("the content type %q is not allowed (macros or embedded objects)", t)
			}
		}
	}
	main := c.mainDocument()
	if main == "" {
		c.problem("no main document (officeDocument relationship in _rels/.rels)")
	} else if _, ok := c.parts["word/styles.xml"]; !ok && c.mode == Reference {
		c.problem("no word/styles.xml: a reference document gives its styles")
	}
}

// mainDocument returns the part the package's officeDocument relationship
// names, if it exists.
func (c *checker) mainDocument() string {
	rels, err := parseRels(c.parts["_rels/.rels"])
	if err != nil {
		return ""
	}
	for _, r := range rels {
		if r.Type == relOfficeDocument && r.TargetMode != "External" {
			p := resolve("", r.Target)
			if _, ok := c.parts[p]; ok {
				return p
			}
		}
	}
	return ""
}

type relationship struct {
	ID         string `xml:"Id,attr"`
	Type       string `xml:"Type,attr"`
	Target     string `xml:"Target,attr"`
	TargetMode string `xml:"TargetMode,attr"`
}

func parseRels(b []byte) ([]relationship, error) {
	if b == nil {
		return nil, errors.New("missing")
	}
	var rels struct {
		XMLName xml.Name       `xml:"Relationships"`
		Rels    []relationship `xml:"Relationship"`
	}
	if err := xml.Unmarshal(b, &rels); err != nil {
		return nil, err
	}
	if rels.XMLName.Space != nsRel {
		return nil, errors.New("not a relationships part")
	}
	return rels.Rels, nil
}

// resolve returns the part a relationship target names, relative to the
// directory of the part the relationships belong to.
func resolve(dir, target string) string {
	if strings.HasPrefix(target, "/") {
		return strings.TrimPrefix(path.Clean(target), "/")
	}
	return strings.TrimPrefix(path.Clean(path.Join("/", dir, target)), "/")
}

// part checks one part by its kind.
func (c *checker) part(name string) {
	lower := strings.ToLower(name)
	base := path.Base(lower)
	switch {
	case base == "vbaproject.bin" || base == "vbadata.xml" || strings.HasPrefix(lower, "word/activex/") ||
		strings.HasPrefix(lower, "word/embeddings/") || strings.HasPrefix(lower, "customui/"):
		c.problem("the part %q holds macros, controls or embedded objects", name)
	case strings.HasSuffix(lower, ".rels"):
		c.rels(name)
	case strings.HasSuffix(lower, ".xml"):
		c.xmlPart(name)
	}
}

// rels checks the relationships of a part.
func (c *checker) rels(name string) {
	rels, err := parseRels(c.parts[name])
	if err != nil {
		c.problem("%q is not a well-formed relationships part", name)
		return
	}
	// _rels/x.xml.rels describes x.xml in the parent directory.
	dir := path.Dir(path.Dir(name))
	if dir == "." {
		dir = ""
	}
	for _, r := range rels {
		kind := r.Type[strings.LastIndex(r.Type, "relationships/")+len("relationships/"):]
		if what, bad := forbiddenRelTypes[kind]; bad && strings.Contains(r.Type, "relationships/") {
			c.problem("%q has a relationship to %s", name, what)
			continue
		}
		if strings.EqualFold(r.TargetMode, "External") {
			c.external(name, r)
			continue
		}
		if r.TargetMode != "" && r.TargetMode != "Internal" {
			c.problem("%q has a relationship with the target mode %q", name, r.TargetMode)
			continue
		}
		target, _, _ := strings.Cut(r.Target, "#")
		if target == "" {
			continue // a reference within the source part
		}
		if u, err := url.Parse(target); err != nil || u.Scheme != "" {
			c.problem("%q has an internal relationship to %q", name, r.Target)
			continue
		}
		if _, ok := c.parts[resolve(dir, target)]; !ok {
			c.problem("%q has a relationship to the missing part %q", name, resolve(dir, target))
		}
	}
}

// external accepts an external relationship only as a hyperlink to an
// http, https or mailto target: links in findings, and in a reference
// document (Pandoc's own has some in its sample text). A hyperlink is
// followed only when the reader clicks it; an external image, template or
// object would be fetched when the document opens.
func (c *checker) external(name string, r relationship) {
	if r.Type != relHyperlink {
		c.problem("%q has an external relationship that is not a hyperlink (%s)", name, r.Type)
		return
	}
	u, err := url.Parse(r.Target)
	if err != nil {
		c.problem("%q has a hyperlink to an invalid address", name)
		return
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "mailto":
	default:
		c.problem("%q has a hyperlink with the scheme %q", name, u.Scheme)
	}
}

// xmlPart checks that a part is well-formed XML without a document type
// declaration, and scans WordprocessingML for forbidden elements and field
// codes.
func (c *checker) xmlPart(name string) {
	dec := xml.NewDecoder(bytes.NewReader(c.parts[name]))
	dec.Strict = true
	depth := 0
	// fields are the open complex fields (fldChar begin … separate/end),
	// innermost last, with the instruction text collected so far.
	var fields []*strings.Builder
	inInstr := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			c.problem("%q is not well-formed XML", name)
			return
		}
		switch t := tok.(type) {
		case xml.Directive:
			c.problem("%q has a document type declaration", name)
			return
		case xml.StartElement:
			if depth++; depth > maxXMLDepth {
				c.problem("%q nests elements deeper than %d", name, maxXMLDepth)
				return
			}
			if t.Name.Space != nsW {
				continue
			}
			if what, bad := forbiddenElements[t.Name.Local]; bad {
				c.problem("%q contains %s", name, what)
			}
			switch t.Name.Local {
			case "fldSimple":
				c.field(name, attr(t, "instr"))
			case "fldChar":
				switch attr(t, "fldCharType") {
				case "begin":
					fields = append(fields, &strings.Builder{})
				case "separate", "end":
					if n := len(fields); n > 0 && fields[n-1] != nil {
						c.field(name, fields[n-1].String())
						fields[n-1] = nil // checked
					}
					if attr(t, "fldCharType") == "end" && len(fields) > 0 {
						fields = fields[:len(fields)-1]
					}
				}
			case "instrText":
				inInstr = true
			}
		case xml.EndElement:
			depth--
			if t.Name.Space == nsW && t.Name.Local == "instrText" {
				inInstr = false
			}
		case xml.CharData:
			if inInstr && len(fields) > 0 && fields[len(fields)-1] != nil {
				fields[len(fields)-1].Write(t)
			}
		}
	}
	for _, f := range fields {
		if f != nil {
			c.field(name, f.String())
		}
	}
}

// field checks a field instruction against allowedFields.
func (c *checker) field(part, instr string) {
	fs := strings.Fields(instr)
	if len(fs) == 0 {
		return
	}
	code := strings.ToUpper(strings.TrimPrefix(fs[0], "\\"))
	if !slices.Contains(allowedFields, code) {
		c.problem("%q contains the field %s, which is not allowed", part, truncate(code, 40))
	}
}

func attr(e xml.StartElement, local string) string {
	for _, a := range e.Attr {
		if a.Name.Local == local && (a.Name.Space == nsW || a.Name.Space == "") {
			return a.Value
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
