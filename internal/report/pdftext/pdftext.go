// Package pdftext extracts the text of PDFs written by Typst, so that tests
// can check what a report shows: the text, its fill colors (code
// highlighting), the document language and the bookmarks. It is
// not a general PDF reader.
// It supports what Typst 0.15 writes: indirect objects one after the other,
// no object streams and no encryption; fonts whose ToUnicode map gives the
// characters of every glyph; Form XObjects. It fails on anything it does not
// understand instead of returning partial text.
//
// Only tests use it, on PDFs they rendered themselves.
package pdftext

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Text returns the text of every page, pages separated by a form feed.
// Within a page, a change of the baseline starts a new line; runs on the
// same baseline are joined without a separator (Typst writes spaces as
// glyphs).
func Text(pdf []byte) (string, error) {
	pages, err := Pages(pdf)
	if err != nil {
		return "", err
	}
	return strings.Join(pages, "\f"), nil
}

// Pages returns the text of each page in document order.
func Pages(pdf []byte) ([]string, error) {
	var out []string
	err := eachPage(pdf, func(x *extractor) {
		out = append(out, x.out.String())
	})
	return out, err
}

// A Run is text shown with one fill color. Fill is the color space and
// operands of the nonstroking color ("c1 0.84 0.22 0.28"); "" is the
// default (black).
type Run struct {
	Text string
	Fill string
}

// Runs returns the text of every page as it is shown: one Run per text
// operator, in content order, with the fill color in effect.
func Runs(pdf []byte) ([]Run, error) {
	var out []Run
	err := eachPage(pdf, func(x *extractor) {
		out = append(out, x.runs...)
	})
	return out, err
}

func eachPage(pdf []byte, visit func(*extractor)) error {
	d, err := parse(pdf)
	if err != nil {
		return err
	}
	root, err := d.catalog()
	if err != nil {
		return err
	}
	pages, err := d.dict(root["Pages"])
	if err != nil {
		return fmt.Errorf("pages: %w", err)
	}
	return d.walkPages(pages, nil, 0, func(page, res dict) error {
		x, err := d.pageText(page, res)
		if err != nil {
			return err
		}
		visit(x)
		return nil
	})
}

// Document is what a PDF says about itself.
type Document struct {
	// Lang is the catalog's /Lang, "" without one.
	Lang string
	// Bookmarks are the titles of the outline in order, each prefixed by
	// two spaces per level below the top.
	Bookmarks []string
}

// Info returns the document language and the bookmarks.
func Info(pdf []byte) (Document, error) {
	d, err := parse(pdf)
	if err != nil {
		return Document{}, err
	}
	root, err := d.catalog()
	if err != nil {
		return Document{}, err
	}
	var doc Document
	if l, ok := d.resolve(root["Lang"]).(str); ok {
		doc.Lang = textString(l)
	}
	if o, ok := root["Outlines"]; ok {
		od, err := d.dict(o)
		if err != nil {
			return Document{}, fmt.Errorf("outlines: %w", err)
		}
		if err := d.outline(od["First"], 0, &doc.Bookmarks); err != nil {
			return Document{}, err
		}
	}
	return doc, nil
}

// outline appends the titles of item and its siblings, depth first.
func (d *document) outline(item any, depth int, out *[]string) error {
	if depth > 16 {
		return errors.New("outline too deep")
	}
	for n := 0; item != nil; n++ {
		if n > 100_000 {
			return errors.New("outline too long")
		}
		it, err := d.dict(item)
		if err != nil {
			return fmt.Errorf("outline item: %w", err)
		}
		title, _ := d.resolve(it["Title"]).(str)
		*out = append(*out, strings.Repeat("  ", depth)+textString(title))
		if first, ok := it["First"]; ok {
			if err := d.outline(first, depth+1, out); err != nil {
				return err
			}
		}
		item = it["Next"]
	}
	return nil
}

// textString decodes a PDF text string: UTF-16BE with a byte order mark,
// else (for what Typst writes) ASCII.
func textString(s str) string {
	if len(s) >= 2 && s[0] == 0xFE && s[1] == 0xFF {
		return utf16be(s[2:])
	}
	return string(s)
}

// Object model.

type (
	name  string
	str   []byte
	array []any
	dict  map[name]any
	ref   struct{ num, gen int }
	op    string // a content stream operator
)

type stream struct {
	dict dict
	raw  []byte
}

type document struct {
	objects map[int]any
	cmaps   map[ref]*cmap
}

var objHeader = regexp.MustCompile(`(\d+)\s+(\d+)\s+obj\b`)

// parse reads the indirect objects in file order. Streams are skipped by
// their length, so binary stream content never looks like an object.
func parse(pdf []byte) (*document, error) {
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		return nil, errors.New("not a PDF")
	}
	d := &document{objects: map[int]any{}, cmaps: map[ref]*cmap{}}
	pos := 0
	for {
		loc := objHeader.FindSubmatchIndex(pdf[pos:])
		if loc == nil {
			break
		}
		num, _ := strconv.Atoi(string(pdf[pos+loc[2] : pos+loc[3]]))
		l := &lexer{src: pdf, pos: pos + loc[1]}
		v, err := l.value()
		if err != nil {
			return nil, fmt.Errorf("object %d: %w", num, err)
		}
		if dd, ok := v.(dict); ok {
			if dd["Type"] == name("ObjStm") {
				return nil, errors.New("object streams are not supported")
			}
			l.skipSpace()
			if l.keyword("stream") {
				raw, err := l.streamData(dd)
				if err != nil {
					return nil, fmt.Errorf("object %d: %w", num, err)
				}
				v = &stream{dict: dd, raw: raw}
			}
		}
		l.skipSpace()
		if !l.keyword("endobj") {
			return nil, fmt.Errorf("object %d: endobj missing", num)
		}
		if _, dup := d.objects[num]; dup {
			return nil, fmt.Errorf("object %d defined twice (incremental updates are not supported)", num)
		}
		d.objects[num] = v
		pos = l.pos
	}
	if len(d.objects) == 0 {
		return nil, errors.New("no objects")
	}
	if t := bytes.LastIndex(pdf, []byte("trailer")); t >= 0 && bytes.Contains(pdf[t:], []byte("/Encrypt")) {
		return nil, errors.New("encryption is not supported")
	}
	return d, nil
}

func (d *document) resolve(v any) any {
	for range 32 {
		r, ok := v.(ref)
		if !ok {
			return v
		}
		v = d.objects[r.num]
	}
	return nil
}

func (d *document) dict(v any) (dict, error) {
	switch x := d.resolve(v).(type) {
	case dict:
		return x, nil
	case *stream:
		return x.dict, nil
	default:
		return nil, fmt.Errorf("expected a dictionary, got %T", x)
	}
}

func (d *document) catalog() (dict, error) {
	for _, o := range d.objects {
		if dd, ok := o.(dict); ok && dd["Type"] == name("Catalog") {
			return dd, nil
		}
	}
	return nil, errors.New("no catalog")
}

// walkPages visits the leaves of the page tree in order, with the resources
// they inherit.
func (d *document) walkPages(node, inherited dict, depth int, visit func(dict, dict) error) error {
	if depth > 32 {
		return errors.New("page tree too deep")
	}
	res := inherited
	if r, ok := node["Resources"]; ok {
		rd, err := d.dict(r)
		if err != nil {
			return fmt.Errorf("resources: %w", err)
		}
		res = rd
	}
	switch node["Type"] {
	case name("Page"):
		return visit(node, res)
	case name("Pages"):
		kids, ok := d.resolve(node["Kids"]).(array)
		if !ok {
			return errors.New("pages without kids")
		}
		for _, k := range kids {
			kd, err := d.dict(k)
			if err != nil {
				return err
			}
			if err := d.walkPages(kd, res, depth+1, visit); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unexpected page tree node %v", node["Type"])
	}
}

func (d *document) pageText(page, res dict) (*extractor, error) {
	x := &extractor{doc: d, lastY: math.NaN()}
	var content []byte
	switch c := d.resolve(page["Contents"]).(type) {
	case *stream:
		b, err := c.decode()
		if err != nil {
			return nil, err
		}
		content = b
	case array:
		for _, part := range c {
			s, ok := d.resolve(part).(*stream)
			if !ok {
				return nil, errors.New("page content is not a stream")
			}
			b, err := s.decode()
			if err != nil {
				return nil, err
			}
			content = append(append(content, b...), '\n')
		}
	case nil:
		return x, nil
	default:
		return nil, fmt.Errorf("page content of type %T", c)
	}
	if err := x.run(content, res, identity, "", 0); err != nil {
		return nil, err
	}
	return x, nil
}

// decode applies the stream's filters; FlateDecode and ASCIIHexDecode are
// all Typst uses for text, fonts and forms.
func (s *stream) decode() ([]byte, error) {
	var filters []any
	switch f := s.dict["Filter"].(type) {
	case nil:
	case name:
		filters = []any{f}
	case array:
		filters = f
	default:
		return nil, fmt.Errorf("filter of type %T", f)
	}
	b := s.raw
	for _, f := range filters {
		switch f {
		case name("FlateDecode"):
			if _, ok := s.dict["DecodeParms"]; ok {
				return nil, errors.New("FlateDecode with parameters is not supported")
			}
			r, err := zlib.NewReader(bytes.NewReader(b))
			if err != nil {
				return nil, fmt.Errorf("flate: %w", err)
			}
			out, err := io.ReadAll(io.LimitReader(r, 256<<20))
			if err != nil {
				return nil, fmt.Errorf("flate: %w", err)
			}
			b = out
		case name("ASCIIHexDecode"):
			h := bytes.Map(func(r rune) rune {
				if r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == '\f' {
					return -1
				}
				return r
			}, b)
			h = bytes.TrimSuffix(h, []byte(">"))
			if len(h)%2 == 1 {
				h = append(h, '0')
			}
			out := make([]byte, hex.DecodedLen(len(h)))
			if _, err := hex.Decode(out, h); err != nil {
				return nil, fmt.Errorf("hex: %w", err)
			}
			b = out
		default:
			return nil, fmt.Errorf("filter %v is not supported", f)
		}
	}
	return b, nil
}

// Text extraction.

type matrix [6]float64

var identity = matrix{1, 0, 0, 1, 0, 0}

// mul returns m × n (m applied first).
func (m matrix) mul(n matrix) matrix {
	return matrix{
		m[0]*n[0] + m[1]*n[2], m[0]*n[1] + m[1]*n[3],
		m[2]*n[0] + m[3]*n[2], m[2]*n[1] + m[3]*n[3],
		m[4]*n[0] + m[5]*n[2] + n[4], m[4]*n[1] + m[5]*n[3] + n[5],
	}
}

type extractor struct {
	doc   *document
	out   strings.Builder
	runs  []Run
	lastY float64
}

// gstate is the part of the graphics state the extractor follows.
type gstate struct {
	ctm   matrix
	space string // nonstroking color space
	fill  string
}

// run interprets a content stream: the graphics state's transformation
// (q, Q, cm) and fill color (cs, sc, scn, g, rg, k), the text matrix (Tm,
// Td, TD, T*), the font (Tf), the text operators (Tj, TJ, ', ") and Form
// XObjects (Do).
func (x *extractor) run(content []byte, res dict, ctm matrix, fill string, depth int) error {
	if depth > 8 {
		return errors.New("forms nested too deeply")
	}
	var (
		stack   []gstate
		space   string
		tm, tlm = identity, identity
		leading float64
		font    *cmap
		args    []any
	)
	show := func(s str) error {
		if font == nil {
			return errors.New("text shown without a font")
		}
		y := tm.mul(ctm)[5]
		if !math.IsNaN(x.lastY) && math.Abs(y-x.lastY) > 0.5 {
			x.out.WriteByte('\n')
		}
		x.lastY = y
		t := font.decode(s)
		x.out.WriteString(t)
		x.runs = append(x.runs, Run{Text: t, Fill: fill})
		return nil
	}
	color := func(prefix string) {
		parts := []string{}
		if prefix != "" {
			parts = append(parts, prefix)
		}
		for _, a := range args {
			parts = append(parts, fmt.Sprint(a))
		}
		fill = strings.Join(parts, " ")
	}
	l := &lexer{src: content, content: true}
	for {
		l.skipSpace()
		if l.pos >= len(l.src) {
			return nil
		}
		v, err := l.value()
		if err != nil {
			return err
		}
		o, isOp := v.(op)
		if !isOp {
			args = append(args, v)
			continue
		}
		nums := func(n int) ([]float64, error) {
			if len(args) < n {
				return nil, fmt.Errorf("%s needs %d operands", o, n)
			}
			out := make([]float64, n)
			for i, a := range args[len(args)-n:] {
				f, ok := a.(float64)
				if !ok {
					return nil, fmt.Errorf("%s operand %d is %T", o, i, a)
				}
				out[i] = f
			}
			return out, nil
		}
		switch o {
		case "q":
			stack = append(stack, gstate{ctm: ctm, space: space, fill: fill})
		case "Q":
			if len(stack) == 0 {
				return errors.New("operator Q without q")
			}
			g := stack[len(stack)-1]
			ctm, space, fill, stack = g.ctm, g.space, g.fill, stack[:len(stack)-1]
		case "cs":
			if len(args) == 0 {
				return errors.New("operator cs without a name")
			}
			n, ok := args[len(args)-1].(name)
			if !ok {
				return errors.New("operator cs without a name")
			}
			space = string(n)
			fill = space
		case "sc", "scn":
			color(space)
		case "g", "rg", "k":
			space = ""
			color(string(o))
		case "cm":
			n, err := nums(6)
			if err != nil {
				return err
			}
			ctm = matrix(n).mul(ctm)
		case "BT":
			tm, tlm = identity, identity
		case "Tm":
			n, err := nums(6)
			if err != nil {
				return err
			}
			tm, tlm = matrix(n), matrix(n)
		case "Td", "TD":
			n, err := nums(2)
			if err != nil {
				return err
			}
			if o == "TD" {
				leading = -n[1]
			}
			tlm = matrix{1, 0, 0, 1, n[0], n[1]}.mul(tlm)
			tm = tlm
		case "TL":
			n, err := nums(1)
			if err != nil {
				return err
			}
			leading = n[0]
		case "T*":
			tlm = matrix{1, 0, 0, 1, 0, -leading}.mul(tlm)
			tm = tlm
		case "Tf":
			if len(args) < 2 {
				return errors.New("operator Tf needs 2 operands")
			}
			fn, ok := args[len(args)-2].(name)
			if !ok {
				return errors.New("operator Tf without a font name")
			}
			if font, err = x.font(res, fn); err != nil {
				return err
			}
		case "Tj", "'", "\"":
			if o != "Tj" {
				tlm = matrix{1, 0, 0, 1, 0, -leading}.mul(tlm)
				tm = tlm
			}
			if len(args) == 0 {
				return fmt.Errorf("%s without a string", o)
			}
			s, ok := args[len(args)-1].(str)
			if !ok {
				return fmt.Errorf("%s operand is %T", o, args[len(args)-1])
			}
			if err := show(s); err != nil {
				return err
			}
		case "TJ":
			if len(args) == 0 {
				return errors.New("TJ without an array")
			}
			a, ok := args[len(args)-1].(array)
			if !ok {
				return fmt.Errorf("TJ operand is %T", args[len(args)-1])
			}
			// One run: the numbers between the strings only move glyphs.
			var all str
			for _, e := range a {
				if s, ok := e.(str); ok {
					all = append(all, s...)
				}
			}
			if err := show(all); err != nil {
				return err
			}
		case "Do":
			if len(args) == 0 {
				return errors.New("operator Do without a name")
			}
			xn, ok := args[len(args)-1].(name)
			if !ok {
				return errors.New("operator Do without a name")
			}
			if err := x.form(res, xn, ctm, fill, depth); err != nil {
				return err
			}
		case "BI", "ID", "EI":
			return errors.New("inline images are not supported")
		}
		args = args[:0]
	}
}

func (x *extractor) form(res dict, n name, ctm matrix, fill string, depth int) error {
	xobjects, err := x.doc.dict(res["XObject"])
	if err != nil {
		return fmt.Errorf("XObject %s: %w", n, err)
	}
	s, ok := x.doc.resolve(xobjects[n]).(*stream)
	if !ok {
		return fmt.Errorf("XObject %s is not a stream", n)
	}
	if s.dict["Subtype"] != name("Form") {
		return nil // an image
	}
	if m, ok := s.dict["Matrix"].(array); ok && len(m) == 6 {
		var fm matrix
		for i, v := range m {
			f, ok := v.(float64)
			if !ok {
				return errors.New("form matrix is not numeric")
			}
			fm[i] = f
		}
		ctm = fm.mul(ctm)
	}
	fres := res
	if r, ok := s.dict["Resources"]; ok {
		if fres, err = x.doc.dict(r); err != nil {
			return err
		}
	}
	content, err := s.decode()
	if err != nil {
		return err
	}
	return x.run(content, fres, ctm, fill, depth+1)
}

func (x *extractor) font(res dict, n name) (*cmap, error) {
	fonts, err := x.doc.dict(res["Font"])
	if err != nil {
		return nil, fmt.Errorf("font %s: %w", n, err)
	}
	fr, ok := fonts[n].(ref)
	if !ok {
		return nil, fmt.Errorf("font %s is not an indirect object", n)
	}
	if c, ok := x.doc.cmaps[fr]; ok {
		return c, nil
	}
	fd, err := x.doc.dict(fr)
	if err != nil {
		return nil, err
	}
	tu, ok := x.doc.resolve(fd["ToUnicode"]).(*stream)
	if !ok {
		return nil, fmt.Errorf("font %s has no ToUnicode map", n)
	}
	b, err := tu.decode()
	if err != nil {
		return nil, err
	}
	c, err := parseCMap(b)
	if err != nil {
		return nil, fmt.Errorf("font %s: %w", n, err)
	}
	x.doc.cmaps[fr] = c
	return c, nil
}

// ToUnicode maps.

type cmap struct {
	width int // bytes per code
	m     map[uint32]string
}

// decode maps each code of s to its characters; an unmapped code becomes
// U+FFFD, so a test sees it.
func (c *cmap) decode(s str) string {
	var b strings.Builder
	for i := 0; i+c.width <= len(s); i += c.width {
		var code uint32
		for _, by := range s[i : i+c.width] {
			code = code<<8 | uint32(by)
		}
		if t, ok := c.m[code]; ok {
			b.WriteString(t)
		} else {
			b.WriteRune('�')
		}
	}
	return b.String()
}

func parseCMap(src []byte) (*cmap, error) {
	c := &cmap{m: map[uint32]string{}}
	l := &lexer{src: src, content: true}
	var args []any
	mode := ""
	for {
		l.skipSpace()
		if l.pos >= len(l.src) {
			break
		}
		v, err := l.value()
		if err != nil {
			return nil, err
		}
		if o, ok := v.(op); ok {
			switch o {
			case "begincodespacerange", "beginbfchar", "beginbfrange":
				mode = string(o)
			case "endcodespacerange":
				if len(args) < 2 {
					return nil, errors.New("empty codespace range")
				}
				lo, _ := args[0].(str)
				c.width = len(lo)
				mode = ""
			case "endbfchar":
				for i := 0; i+1 < len(args); i += 2 {
					src, ok1 := args[i].(str)
					dst, ok2 := args[i+1].(str)
					if !ok1 || !ok2 {
						return nil, errors.New("malformed bfchar")
					}
					c.m[code(src)] = utf16be(dst)
				}
				mode = ""
			case "endbfrange":
				for i := 0; i+2 < len(args); i += 3 {
					lo, ok1 := args[i].(str)
					hi, ok2 := args[i+1].(str)
					if !ok1 || !ok2 || code(hi) < code(lo) || code(hi)-code(lo) > 0xFFFF {
						return nil, errors.New("malformed bfrange")
					}
					// Counting offsets, not codes: a code loop would wrap
					// around at 0xFFFFFFFF and never end.
					first, span := code(lo), int(code(hi)-code(lo))
					switch dst := args[i+2].(type) {
					case str:
						base := utf16.Decode(units(dst))
						for off := 0; off <= span; off++ {
							r := append([]rune{}, base...)
							if len(r) > 0 {
								r[len(r)-1] += rune(off)
							}
							c.m[first+uint32(off)] = string(r)
						}
					case array:
						for off := 0; off <= span && off < len(dst); off++ {
							s, ok := dst[off].(str)
							if !ok {
								return nil, errors.New("malformed bfrange array")
							}
							c.m[first+uint32(off)] = utf16be(s)
						}
					default:
						return nil, errors.New("malformed bfrange destination")
					}
				}
				mode = ""
			}
			args = args[:0]
			continue
		}
		if mode != "" {
			args = append(args, v)
		} else {
			args = args[:0]
		}
	}
	if c.width == 0 {
		return nil, errors.New("CMap without a codespace range")
	}
	return c, nil
}

func code(s str) uint32 {
	var n uint32
	for _, b := range s {
		n = n<<8 | uint32(b)
	}
	return n
}

func units(s str) []uint16 {
	u := make([]uint16, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		u = append(u, uint16(s[i])<<8|uint16(s[i+1]))
	}
	return u
}

func utf16be(s str) string { return string(utf16.Decode(units(s))) }

// Lexer.

type lexer struct {
	src []byte
	pos int
	// content: bare words are operators (content streams, CMaps) instead of
	// keywords of the file structure.
	content bool
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}

func isDelim(c byte) bool { return strings.IndexByte("()<>[]{}/%", c) >= 0 }

func (l *lexer) skipSpace() {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case isSpace(c):
			l.pos++
		case c == '%':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' && l.src[l.pos] != '\r' {
				l.pos++
			}
		default:
			return
		}
	}
}

func (l *lexer) word() string {
	start := l.pos
	for l.pos < len(l.src) && !isSpace(l.src[l.pos]) && !isDelim(l.src[l.pos]) {
		l.pos++
	}
	return string(l.src[start:l.pos])
}

// keyword consumes kw if it comes next as a whole word.
func (l *lexer) keyword(kw string) bool {
	if !bytes.HasPrefix(l.src[l.pos:], []byte(kw)) {
		return false
	}
	end := l.pos + len(kw)
	if end < len(l.src) && !isSpace(l.src[end]) && !isDelim(l.src[end]) {
		return false
	}
	l.pos = end
	return true
}

// streamData reads the data after the stream keyword. /Length must be a
// direct integer, as Typst writes it.
func (l *lexer) streamData(d dict) ([]byte, error) {
	if l.pos < len(l.src) && l.src[l.pos] == '\r' {
		l.pos++
	}
	if l.pos < len(l.src) && l.src[l.pos] == '\n' {
		l.pos++
	}
	n, ok := d["Length"].(float64)
	if !ok || n < 0 || n != math.Trunc(n) || l.pos+int(n) > len(l.src) {
		return nil, errors.New("stream without a usable direct /Length")
	}
	data := l.src[l.pos : l.pos+int(n)]
	l.pos += int(n)
	l.skipSpace()
	if !l.keyword("endstream") {
		return nil, errors.New("endstream missing")
	}
	return data, nil
}

func (l *lexer) value() (any, error) {
	l.skipSpace()
	if l.pos >= len(l.src) {
		return nil, io.ErrUnexpectedEOF
	}
	switch c := l.src[l.pos]; {
	case c == '/':
		l.pos++
		return name(l.word()), nil
	case c == '(':
		return l.literal()
	case c == '<' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '<':
		l.pos += 2
		d := dict{}
		for {
			l.skipSpace()
			if bytes.HasPrefix(l.src[l.pos:], []byte(">>")) {
				l.pos += 2
				return d, nil
			}
			k, err := l.value()
			if err != nil {
				return nil, err
			}
			kn, ok := k.(name)
			if !ok {
				return nil, fmt.Errorf("dictionary key of type %T", k)
			}
			v, err := l.value()
			if err != nil {
				return nil, err
			}
			d[kn] = v
		}
	case c == '<':
		l.pos++
		end := bytes.IndexByte(l.src[l.pos:], '>')
		if end < 0 {
			return nil, errors.New("unterminated hex string")
		}
		h := bytes.Map(func(r rune) rune {
			if strings.ContainsRune(" \n\r\t\f\x00", r) {
				return -1
			}
			return r
		}, l.src[l.pos:l.pos+end])
		l.pos += end + 1
		if len(h)%2 == 1 {
			h = append(h, '0')
		}
		out := make([]byte, hex.DecodedLen(len(h)))
		if _, err := hex.Decode(out, h); err != nil {
			return nil, err
		}
		return str(out), nil
	case c == '[':
		l.pos++
		var a array
		for {
			l.skipSpace()
			if l.pos < len(l.src) && l.src[l.pos] == ']' {
				l.pos++
				return a, nil
			}
			v, err := l.value()
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
	case c == ']' || c == '>' || c == ')' || c == '{' || c == '}':
		return nil, fmt.Errorf("unexpected %q at %d", c, l.pos)
	}
	w := l.word()
	if w == "" {
		return nil, fmt.Errorf("unexpected byte %q at %d", l.src[l.pos], l.pos)
	}
	if f, err := strconv.ParseFloat(w, 64); err == nil {
		// An indirect reference "n g R" in the file structure.
		if !l.content && f >= 0 && f == math.Trunc(f) {
			save := l.pos
			l.skipSpace()
			g := l.word()
			l.skipSpace()
			if gen, err := strconv.Atoi(g); err == nil && l.keyword("R") {
				return ref{num: int(f), gen: gen}, nil
			}
			l.pos = save
		}
		return f, nil
	}
	switch w {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	}
	if l.content {
		return op(w), nil
	}
	return nil, fmt.Errorf("unexpected keyword %q", w)
}

func (l *lexer) literal() (str, error) {
	l.pos++ // (
	var out []byte
	depth := 1
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		l.pos++
		switch c {
		case '(':
			depth++
			out = append(out, c)
		case ')':
			depth--
			if depth == 0 {
				return out, nil
			}
			out = append(out, c)
		case '\\':
			if l.pos >= len(l.src) {
				return nil, io.ErrUnexpectedEOF
			}
			e := l.src[l.pos]
			l.pos++
			switch e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case '\r':
				if l.pos < len(l.src) && l.src[l.pos] == '\n' {
					l.pos++
				}
			case '\n':
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for k := 0; k < 2 && l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '7'; k++ {
						v = v*8 + int(l.src[l.pos]-'0')
						l.pos++
					}
					out = append(out, byte(v&0xff)) // PDF ignores overflow of \ddd
					continue
				}
				out = append(out, e)
			}
		default:
			out = append(out, c)
		}
	}
	return nil, io.ErrUnexpectedEOF
}
