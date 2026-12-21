package docx

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"time"
)

// corePart holds the document's properties, among them its dates.
const corePart = "docProps/core.xml"

// coreDate matches the created and modified dates in corePart as Pandoc
// writes them (W3CDTF, UTC).
var coreDate = regexp.MustCompile(`(<dcterms:(?:created|modified) xsi:type="dcterms:W3CDTF">)[0-9T:Z-]{20}(</dcterms:(?:created|modified)>)`)

// Finish prepares the renderer's output for delivery. It sets the
// document's created and modified dates to t (UTC, to the second): Pandoc
// renders under --sandbox with a fixed clock (1970-01-01), so the
// renderer's output carries that date, and the report's generation time
// belongs there. A document body that ends with a table gets an empty
// paragraph after it (EndWithParagraph). Every other part is copied
// unchanged, in its order and with its ZIP headers, so the result is as
// reproducible as the input. A document without both dates is refused.
// Both the delivered reports and the template previews go through it.
func Finish(b []byte, t time.Time) ([]byte, error) {
	return rewrite(b, map[string]func([]byte) ([]byte, error){
		corePart:     dates(t),
		documentPart: EndWithParagraph,
	})
}

// dates sets the created and modified dates of corePart to t.
func dates(t time.Time) func([]byte) ([]byte, error) {
	stamp := []byte(t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z"))
	return func(core []byte) ([]byte, error) {
		if n := len(coreDate.FindAllIndex(core, -1)); n != 2 {
			return nil, fmt.Errorf("%s has %d dates, expected created and modified", corePart, n)
		}
		return coreDate.ReplaceAll(core, append(append([]byte("${1}"), stamp...), "${2}"...)), nil
	}
}

// documentPart is the main document, where Pandoc writes it.
const documentPart = "word/document.xml"

// EndWithParagraph returns the main document part with an empty paragraph
// after a table that ends the body. Pandoc ends the body with the last
// block, which may be a table (a report whose last section is a table),
// while Word always keeps a paragraph after a table: LibreOffice's text
// export loops forever on a body that ends with one.
// Pandoc drops empty paragraphs from its input, so this is done here. A
// body that already ends with a paragraph is returned unchanged.
func EndWithParagraph(doc []byte) ([]byte, error) {
	end := bytes.LastIndex(doc, []byte("</w:body>"))
	if end < 0 {
		if bytes.Contains(doc, []byte("<w:body")) {
			return doc, nil // an empty body (<w:body/>) has no table to close
		}
		return nil, fmt.Errorf("%s has no body", documentPart)
	}
	// The body's own section properties are its last child: only white
	// space follows them. (Section properties inside a paragraph are
	// followed by the rest of that paragraph.)
	at := end
	if i := bytes.LastIndex(doc[:end], []byte("<w:sectPr")); i >= 0 {
		closing := []byte("</w:sectPr>")
		if j := bytes.LastIndex(doc[:end], closing); j > i && len(bytes.TrimSpace(doc[j+len(closing):end])) == 0 {
			at = i
		}
	}
	last := bytes.TrimRight(doc[:at], " \t\r\n")
	if !bytes.HasSuffix(last, []byte("</w:tbl>")) {
		return doc, nil
	}
	at = len(last) // right after the table
	out := make([]byte, 0, len(doc)+6)
	out = append(out, doc[:at]...)
	out = append(out, "<w:p/>"...)
	return append(out, doc[at:]...), nil
}

// rewrite returns the document with the named parts passed through their
// functions. Every other part is copied unchanged, in its order and with
// its ZIP headers; a rewritten part keeps its name, method and time. Each
// named part must be present.
func rewrite(b []byte, parts map[string]func([]byte) ([]byte, error)) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("docx: not a ZIP archive: %w", err)
	}
	var out bytes.Buffer
	out.Grow(len(b) + 64)
	zw := zip.NewWriter(&out)
	done := map[string]bool{}
	for _, f := range zr.File {
		fn, ok := parts[f.Name]
		if !ok || done[f.Name] {
			if err := zw.Copy(f); err != nil {
				return nil, fmt.Errorf("docx: copying %q: %w", f.Name, err)
			}
			continue
		}
		r, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("docx: reading %s: %w", f.Name, err)
		}
		content, err := io.ReadAll(io.LimitReader(r, MaxPartBytes+1))
		_ = r.Close()
		if err != nil {
			return nil, fmt.Errorf("docx: reading %s: %w", f.Name, err)
		}
		if len(content) > MaxPartBytes {
			return nil, fmt.Errorf("docx: the part %q is larger than %d bytes", f.Name, MaxPartBytes)
		}
		if content, err = fn(content); err != nil {
			return nil, fmt.Errorf("docx: %w", err)
		}
		h := f.FileHeader // the same name, method and time as Pandoc wrote
		w, err := zw.CreateHeader(&h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(content); err != nil {
			return nil, err
		}
		done[f.Name] = true
	}
	for name := range parts {
		if !done[name] {
			return nil, fmt.Errorf("docx: no %s", name)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
