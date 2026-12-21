package toolimport

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Limits of the XML reader. The file size is configured
// (imports.max_bytes); the others are fixed, because the memory budget of
// the server counts them (PeakBytes).
const (
	// MaxDepth bounds the nesting of elements.
	MaxDepth = 64
	// MaxElements bounds the elements of one file.
	MaxElements = 2_000_000
	// MaxAttributes bounds the attributes of one element.
	MaxAttributes = 64
	// MaxTokenBytes bounds one token (a text, a start tag with its
	// attributes, a directive) in bytes of input.
	MaxTokenBytes = 8 << 20
	// MaxRecordBytes bounds the text kept of one record (a Burp issue, a
	// Nessus report item, an Nmap host) while it is read.
	MaxRecordBytes = 8 << 20
	// MaxKeptBytes bounds the text an import keeps of a whole file.
	MaxKeptBytes = 16 << 20
)

// PeakBytes is the most memory one import holds at a time: the kept text
// and its stored form, one record, one token and the decoder's buffers. One
// import runs at a time (the slot of Service), so the server's memory
// budget adds it once.
const PeakBytes = 64 << 20

// Reasons of a refused file (FileError.Reason). Stable, part of the API.
const (
	ReasonMalformed           = "malformed"
	ReasonUnknownFormat       = "unknown_format"
	ReasonUnsupportedEncoding = "unsupported_encoding"
	ReasonTooLarge            = "too_large"
	ReasonTooDeep             = "too_deep"
	ReasonTooManyElements     = "too_many_elements"
	ReasonTooManyAttributes   = "too_many_attributes"
	ReasonTokenTooLarge       = "token_too_large"
	ReasonRecordTooLarge      = "record_too_large"
	ReasonTooMuchText         = "too_much_text"
	ReasonTooManyFindings     = "too_many_findings"
	ReasonTooManyHosts        = "too_many_hosts"
	ReasonEmpty               = "empty"
)

// FileError refuses a whole file. Line is the line of the input where the
// problem was found (1-based), 0 when it concerns the file as a whole.
type FileError struct {
	Line   int
	Reason string
}

func (e *FileError) Error() string {
	return fmt.Sprintf("import file refused at line %d: %s", e.Line, e.Reason)
}

// errTooLarge is returned by the limited reader at the file size limit.
var errTooLarge = errors.New("file too large")

// errTokenTooLarge is returned by the limited reader when one token reads
// more than MaxTokenBytes.
var errTokenTooLarge = errors.New("token too large")

// limitedReader counts the input. It fails when the file exceeds max, or
// when more than MaxTokenBytes are read since the decoder returned its last
// token: encoding/xml reads a whole text or tag before it returns it, so
// this is the only place to stop a huge one before it is in memory.
type limitedReader struct {
	r    io.Reader
	n    int64
	max  int64
	mark int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n-l.mark > MaxTokenBytes {
		return 0, errTokenTooLarge
	}
	if l.n >= l.max {
		// One byte more than allowed tells a file of exactly max bytes
		// from a larger one.
		var one [1]byte
		k, err := l.r.Read(one[:])
		if k > 0 {
			return 0, errTooLarge
		}
		return 0, err
	}
	if rest := l.max - l.n; int64(len(p)) > rest {
		p = p[:rest]
	}
	k, err := l.r.Read(p)
	l.n += int64(k)
	return k, err
}

// decoder reads XML tokens within the limits. It never interprets a
// document type declaration: encoding/xml returns it as a directive, and
// with Strict and no Entity map every entity except the five predefined
// ones and character references is an error, so neither external entities
// (XXE) nor entity expansion ("billion laughs") is possible.
type decoder struct {
	in       *limitedReader
	dec      *xml.Decoder
	depth    int
	elements int
}

func newDecoder(r io.Reader, maxBytes int64) *decoder {
	in := &limitedReader{r: r, max: maxBytes}
	dec := xml.NewDecoder(in)
	dec.Strict = true
	dec.Entity = nil
	dec.CharsetReader = charsetReader
	return &decoder{in: in, dec: dec}
}

// charsetReader accepts the encodings tool exports use besides UTF-8:
// US-ASCII (a subset) and ISO-8859-1, converted here. Anything else is
// refused rather than guessed.
func charsetReader(label string, r io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "us-ascii", "ascii":
		return r, nil
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1":
		return &latin1Reader{r: r}, nil
	default:
		return nil, errUnsupportedEncoding
	}
}

var errUnsupportedEncoding = errors.New("unsupported encoding")

// latin1Reader converts ISO-8859-1 to UTF-8: every byte is the code point
// of the same value.
type latin1Reader struct {
	r   io.Reader
	buf []byte
}

func (l *latin1Reader) Read(p []byte) (int, error) {
	for len(l.buf) == 0 {
		var raw [2048]byte
		k, err := l.r.Read(raw[:])
		for _, b := range raw[:k] {
			l.buf = utf8.AppendRune(l.buf, rune(b))
		}
		if k == 0 {
			if err == nil {
				err = io.ErrNoProgress
			}
			return 0, err
		}
	}
	n := copy(p, l.buf)
	l.buf = l.buf[n:]
	return n, nil
}

// line returns the input line the decoder has reached.
func (d *decoder) line() int {
	l, _ := d.dec.InputPos()
	return l
}

// next returns the next token, a copy that stays valid. Comments,
// processing instructions and directives are skipped. At the end of the
// input it returns io.EOF.
func (d *decoder) next() (xml.Token, error) {
	for {
		tok, err := d.dec.Token()
		d.in.mark = d.in.n
		if err != nil {
			return nil, d.fail(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			d.depth++
			d.elements++
			switch {
			case d.depth > MaxDepth:
				return nil, &FileError{Line: d.line(), Reason: ReasonTooDeep}
			case d.elements > MaxElements:
				return nil, &FileError{Line: d.line(), Reason: ReasonTooManyElements}
			case len(t.Attr) > MaxAttributes:
				return nil, &FileError{Line: d.line(), Reason: ReasonTooManyAttributes}
			}
			return t.Copy(), nil
		case xml.EndElement:
			d.depth--
			return t, nil
		case xml.CharData:
			return t.Copy(), nil
		case xml.Comment, xml.ProcInst, xml.Directive:
			continue
		default:
			return nil, &FileError{Line: d.line(), Reason: ReasonMalformed}
		}
	}
}

// fail turns a decoder error into a FileError.
func (d *decoder) fail(err error) error {
	switch {
	case errors.Is(err, io.EOF):
		if d.elements == 0 {
			return &FileError{Line: d.line(), Reason: ReasonEmpty}
		}
		return io.EOF
	case errors.Is(err, errTooLarge):
		return &FileError{Line: d.line(), Reason: ReasonTooLarge}
	case errors.Is(err, errTokenTooLarge):
		return &FileError{Line: d.line(), Reason: ReasonTokenTooLarge}
	case errors.Is(err, errUnsupportedEncoding):
		return &FileError{Line: d.line(), Reason: ReasonUnsupportedEncoding}
	default:
		var fe *FileError
		if errors.As(err, &fe) {
			return fe
		}
		// Syntax errors, unknown entities, invalid characters, a read
		// error of the request body: the file is not usable.
		return &FileError{Line: d.line(), Reason: ReasonMalformed}
	}
}

// root reads up to the document element and returns it.
func (d *decoder) root() (xml.StartElement, error) {
	for {
		tok, err := d.next()
		if errors.Is(err, io.EOF) {
			return xml.StartElement{}, &FileError{Line: d.line(), Reason: ReasonEmpty}
		}
		if err != nil {
			return xml.StartElement{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return xml.StartElement{}, &FileError{Line: d.line(), Reason: ReasonMalformed}
			}
		}
	}
}

// node is an element read into memory: only the elements a format keeps,
// with their text.
type node struct {
	name  string
	attrs map[string]string
	text  []byte
	kids  []*node
}

// attr returns the value of the attribute named local.
func (n *node) attr(local string) string { return n.attrs[local] }

// child returns the first child element named name, or nil.
func (n *node) child(name string) *node {
	for _, k := range n.kids {
		if k.name == name {
			return k
		}
	}
	return nil
}

// children returns the child elements named name.
func (n *node) children(name string) []*node {
	var out []*node
	for _, k := range n.kids {
		if k.name == name {
			out = append(out, k)
		}
	}
	return out
}

// childText returns the text of the first child named name.
func (n *node) childText(name string) string {
	if c := n.child(name); c != nil {
		return string(c.text)
	}
	return ""
}

// record reads the element that start opened, up to its end, into a node.
// keep decides which descendant elements are read (by local name); the
// others are consumed and dropped with their content. The text of a record
// is bounded by MaxRecordBytes.
func (d *decoder) record(start xml.StartElement, keep func(name string) bool) (*node, error) {
	budget := MaxRecordBytes
	root := newNode(start)
	stack := []*node{root}
	skip := 0
	for {
		tok, err := d.next()
		if errors.Is(err, io.EOF) {
			return nil, &FileError{Line: d.line(), Reason: ReasonMalformed}
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if skip > 0 || !keep(t.Name.Local) {
				skip++
				continue
			}
			n := newNode(t)
			top := stack[len(stack)-1]
			top.kids = append(top.kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if skip > 0 {
				skip--
				continue
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return root, nil
			}
		case xml.CharData:
			if skip > 0 {
				continue
			}
			if budget -= len(t); budget < 0 {
				return nil, &FileError{Line: d.line(), Reason: ReasonRecordTooLarge}
			}
			top := stack[len(stack)-1]
			top.text = append(top.text, t...)
		}
	}
}

// skip consumes the element that start opened, up to its end.
func (d *decoder) skip() error {
	depth := 1
	for depth > 0 {
		tok, err := d.next()
		if errors.Is(err, io.EOF) {
			return &FileError{Line: d.line(), Reason: ReasonMalformed}
		}
		if err != nil {
			return err
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			depth--
		}
	}
	return nil
}

func newNode(start xml.StartElement) *node {
	n := &node{name: start.Name.Local}
	if len(start.Attr) > 0 {
		n.attrs = make(map[string]string, len(start.Attr))
		for _, a := range start.Attr {
			n.attrs[a.Name.Local] = a.Value
		}
	}
	return n
}
