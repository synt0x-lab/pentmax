// Package templates manages report templates: uploaded as ZIP
// files, checked, stored as immutable versions in a directory of their own
// with their metadata in the database, previewed with sample data.
package templates

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/docx"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/report"
)

// Package limits. The byte limit is configured
// (reports.template_max_bytes).
const (
	// MaxFiles bounds the files of a template.
	MaxFiles = 500
	// ManifestFile describes a template.
	ManifestFile = report.ManifestPath
	// ManifestFormat is the manifest format. A change templates must follow
	// gets a new number; older ones stay accepted as long as they work.
	ManifestFormat = 1
)

// Problem is one reason a template is refused, or a warning about it.
// File and Line are empty and 0 when the problem is not about a place.
type Problem struct {
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
}

func (p Problem) String() string {
	switch {
	case p.File != "" && p.Line > 0:
		return fmt.Sprintf("%s:%d: %s", p.File, p.Line, p.Message)
	case p.File != "":
		return p.File + ": " + p.Message
	default:
		return p.Message
	}
}

// InvalidError refuses an upload; Problems say why.
type InvalidError struct{ Problems []Problem }

func (e *InvalidError) Error() string {
	msgs := make([]string, 0, len(e.Problems))
	for _, p := range e.Problems {
		msgs = append(msgs, p.String())
	}
	return "invalid report template: " + strings.Join(msgs, "; ")
}

func invalid(file, format string, args ...any) *InvalidError {
	return &InvalidError{Problems: []Problem{{File: file, Message: fmt.Sprintf(format, args...)}}}
}

// fileKinds are the accepted file extensions: text is checked as UTF-8.
var fileKinds = map[string]string{
	".typ": "text", ".json": "text", ".txt": "text", ".md": "text",
	".ttf": "font", ".otf": "font", ".ttc": "font",
	".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image", ".webp": "image", ".svg": "text",
	// Only as report.ReferenceDOCXPath, checked by internal/docx.
	".docx": "docx",
}

// MaxReferenceBytes bounds a template's reference document.
const MaxReferenceBytes = 16 << 20

// Manifest is template.json.
type Manifest struct {
	Format      int    `json:"format"`
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// DataSchema is the report data schema the template reads
	// (report.SchemaVersion).
	DataSchema int `json:"data_schema"`
	// Kind is the kind of report data the template reads (report.Kinds); empty means report.KindReport.
	Kind string `json:"kind,omitempty"`
	// DOCXSections are the template's own DOCX sections, checked by report.ParseDOCXSections.
	DOCXSections []json.RawMessage `json:"docx_sections,omitempty"`
}

// Package is a checked template: its files and manifest.
type Package struct {
	Manifest Manifest
	Files    map[string][]byte
	// Locales are the locales of its catalogs, sorted, en first.
	Locales []string
}

// ReadZip reads and checks the structure of an uploaded ZIP file of at most
// maxBytes; the unpacked files may not exceed maxBytes either. Unpacked
// sizes are counted while reading, never taken from the headers.
func ReadZip(b []byte, maxBytes int64) (map[string][]byte, error) {
	if int64(len(b)) > maxBytes {
		return nil, invalid("", "the file is larger than %d bytes", maxBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, invalid("", "not a ZIP file")
	}
	files := map[string][]byte{}
	folded := map[string]string{}
	budget := maxBytes
	for _, f := range zr.File {
		name := f.Name
		if strings.HasSuffix(name, "/") && f.Mode().IsDir() {
			continue // directory entries carry nothing
		}
		switch {
		case f.Flags&0x1 != 0:
			return nil, invalid(name, "encrypted files are not accepted")
		case !f.Mode().IsRegular():
			return nil, invalid(name, "only regular files are accepted (no links or devices)")
		case f.Method != zip.Store && f.Method != zip.Deflate:
			return nil, invalid(name, "unsupported compression method")
		case !render.ValidPath(name):
			return nil, invalid(name, "invalid path: use letters, digits, '.', '_' and '-', no hidden files, at most %d levels and %d characters",
				render.MaxDepth, render.MaxPathLength)
		case report.Reserved(name):
			return nil, invalid(name, "the path is reserved for pentmax (data.json, pentmax/, evidence/)")
		}
		if other, ok := folded[strings.ToLower(name)]; ok {
			return nil, invalid(name, "differs from %q only in case", other)
		}
		folded[strings.ToLower(name)] = name
		if len(files) >= MaxFiles {
			return nil, invalid("", "more than %d files", MaxFiles)
		}
		content, err := readEntry(f, budget)
		if err != nil {
			return nil, err
		}
		budget -= int64(len(content))
		files[name] = content
	}
	// A file and a directory of the same name cannot both exist.
	for p := range files {
		for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
			if _, ok := files[dir]; ok {
				return nil, invalid(dir, "is both a file and a directory")
			}
		}
	}
	return files, nil
}

func readEntry(f *zip.File, budget int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, invalid(f.Name, "cannot be read: %v", err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, budget+1))
	if err != nil {
		return nil, invalid(f.Name, "cannot be read: %v", err)
	}
	if int64(len(b)) > budget {
		return nil, invalid(f.Name, "the unpacked template is too large")
	}
	return b, nil
}

// Check checks the files of a template: the manifest, the file
// types, the catalogs and the Typst code. Errors refuse the template;
// warnings are kept with the version. locales are the configured report
// locales.
func Check(files map[string][]byte, locales []string) (*Package, []Problem, error) {
	var errs, warnings []Problem
	add := func(file, format string, args ...any) {
		errs = append(errs, Problem{File: file, Message: fmt.Sprintf(format, args...)})
	}
	for _, need := range []string{ManifestFile, render.Entry, report.CatalogPath(report.FallbackLocale)} {
		if _, ok := files[need]; !ok {
			add(need, "is missing")
		}
	}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		ext := strings.ToLower(path.Ext(p))
		kind, ok := fileKinds[ext]
		switch {
		case !ok:
			add(p, "files of this type are not accepted (Typst, JSON, text, fonts, images and the reference document are)")
		case kind == "text" && !utf8.Valid(files[p]):
			add(p, "is not valid UTF-8")
		case kind == "docx" && p != report.ReferenceDOCXPath:
			add(p, "the only Word file a template may contain is its reference document, %s", report.ReferenceDOCXPath)
		case kind == "docx" && len(files[p]) > MaxReferenceBytes:
			add(p, "the reference document is larger than %d bytes", MaxReferenceBytes)
		case kind == "docx":
			// Macros, embedded objects, fields that load files and external
			// targets are refused: the document's styles, headers and
			// footers go into every DOCX the template renders.
			for _, msg := range docx.Problems(docx.Check(files[p], docx.Reference)) {
				add(p, "%s", msg)
			}
		}
	}
	m, err := parseManifest(files[ManifestFile])
	if err != nil && files[ManifestFile] != nil {
		add(ManifestFile, "%v", err)
	}
	if err == nil && len(m.DOCXSections) > 0 {
		// Every problem of the declarations is listed.
		_, problems := report.ParseDOCXSections(m.Kind, m.DOCXSections, parsedCatalogs(files))
		for _, p := range problems {
			add(ManifestFile, "%s", p)
		}
	}
	locales2, catErrs, catWarnings := checkCatalogs(files, locales)
	errs = append(errs, catErrs...)
	warnings = append(warnings, catWarnings...)
	errs = append(errs, CheckCode(files)...)
	if len(errs) > 0 {
		return nil, warnings, &InvalidError{Problems: errs}
	}
	return &Package{Manifest: m, Files: files, Locales: locales2}, warnings, nil
}

func parseManifest(b []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("not a valid manifest: %w", err)
	}
	if dec.More() {
		return m, errors.New("trailing data after the manifest")
	}
	switch {
	case m.Format != ManifestFormat:
		return m, fmt.Errorf("format must be %d", ManifestFormat)
	case !ValidName(m.Name):
		return m, errors.New("name must be 2 to 63 lowercase letters, digits and '-', starting with a letter or digit")
	case !validText(m.Title, 1, 100):
		return m, errors.New("title must be 1 to 100 characters without control characters")
	case !validText(m.Description, 0, 1000) && m.Description != "":
		return m, errors.New("description must be at most 1000 characters without control characters")
	case m.DataSchema != report.SchemaVersion:
		return m, fmt.Errorf("data_schema is %d, but pentmax writes report data schema %d", m.DataSchema, report.SchemaVersion)
	case m.Kind == "":
		m.Kind = report.KindReport
	case !slices.Contains(report.Kinds, m.Kind):
		return m, fmt.Errorf("kind must be one of %s", strings.Join(report.Kinds, ", "))
	}
	return m, nil
}

// parsedCatalogs returns the template's catalogs that parse, by locale
// (checkCatalogs reports the others).
func parsedCatalogs(files map[string][]byte) map[string]map[string]string {
	out := map[string]map[string]string{}
	for p, b := range files {
		dir, file := path.Split(p)
		if dir != report.CatalogDir+"/" || path.Ext(file) != ".json" {
			continue
		}
		if c, err := report.ParseCatalog(b); err == nil {
			out[strings.TrimSuffix(file, ".json")] = c
		}
	}
	return out
}

// CanonicalTar returns the stored form of a template: a tar archive with
// sorted paths and fixed times and modes (render.Bundle.WriteTar), so the
// same files always have the same SHA-256.
func CanonicalTar(files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	if err := (render.Bundle{Files: files}).WriteTar(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// zipEpoch is the modification time of every entry of a download (the ZIP
// format cannot store dates before 1980).
var zipEpoch = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

// WriteZip writes files as a ZIP archive in path order (a version's
// download, ready to change and upload again).
func WriteZip(w io.Writer, files map[string][]byte) error {
	zw := zip.NewWriter(w)
	for _, p := range slices.Sorted(maps.Keys(files)) {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: p, Method: zip.Deflate, Modified: zipEpoch})
		if err != nil {
			return err
		}
		if _, err := fw.Write(files[p]); err != nil {
			return err
		}
	}
	return zw.Close()
}
