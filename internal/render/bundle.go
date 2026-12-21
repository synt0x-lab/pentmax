// Package render is the contract between pentmax and its renderer
// container: the job bundle (a tar archive of a Typst project),
// its safe extraction, the HTTP client the application uses and the error
// codes both sides share.
//
// User content never becomes Typst markup: templates read it as data
// (data.json). The bundle format only decides which files the renderer
// sees; the renderer confines Typst to them (--root).
package render

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Entry is the file Typst compiles; every PDF bundle has one.
const Entry = "main.typ"

// Format is the kind of document a bundle renders to.
type Format string

// Formats of a rendered document.
const (
	// FormatPDF is a Typst project (Entry) rendered to PDF.
	FormatPDF Format = "pdf"
	// FormatDOCX is a Pandoc document (EntryDOCX), optionally with a
	// reference document (ReferenceDOCX), rendered to DOCX.
	FormatDOCX Format = "docx"
)

// DOCX bundles hold exactly these files.
const (
	// EntryDOCX is the Pandoc document (Pandoc's JSON form of its AST).
	EntryDOCX = "document.json"
	// ReferenceDOCX is the optional reference document that gives a DOCX
	// its styles, headers and footers.
	ReferenceDOCX = "reference.docx"
)

// entry returns the file a bundle of format f must contain.
func (f Format) entry() string {
	if f == FormatDOCX {
		return EntryDOCX
	}
	return Entry
}

// allowed reports whether a bundle of format f may contain the file p: a
// DOCX bundle holds its entry and the reference document, nothing else.
func (f Format) allowed(p string) bool {
	if f == FormatDOCX {
		return p == EntryDOCX || p == ReferenceDOCX
	}
	return true
}

// Bundle limits shared by both sides. The total size is configured on the
// renderer (and checked by the client against the same value).
const (
	// MaxFiles bounds the entries of a bundle.
	MaxFiles = 2000
	// MaxPathLength bounds the length of a file path in a bundle.
	MaxPathLength = 200
	// MaxDepth bounds the directory depth of a file path.
	MaxDepth = 8
)

// namePattern admits relative paths of plain segments: letters, digits,
// '.', '_' and '-', no leading dot (so no "." or ".." and no hidden files).
var namePattern = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$`)

// ValidPath reports whether p may name a file in a bundle.
func ValidPath(p string) bool {
	return len(p) <= MaxPathLength && namePattern.MatchString(p) && strings.Count(p, "/") < MaxDepth
}

// Bundle is a Typst project (FormatPDF) or a Pandoc document (FormatDOCX):
// file paths (ValidPath) and their content.
type Bundle struct {
	Files map[string][]byte
	// Format is the format to render; the zero value is FormatPDF.
	Format Format
}

// format returns the bundle's format, FormatPDF for the zero value.
func (b Bundle) format() Format {
	if b.Format == "" {
		return FormatPDF
	}
	return b.Format
}

// Size returns the sum of the file sizes.
func (b Bundle) Size() int64 {
	var n int64
	for _, c := range b.Files {
		n += int64(len(c))
	}
	return n
}

// Validate checks the bundle against the shared limits and maxBytes.
func (b Bundle) Validate(maxBytes int64) error {
	f := b.format()
	if f != FormatPDF && f != FormatDOCX {
		return bundleError("unknown format %q", f)
	}
	if _, ok := b.Files[f.entry()]; !ok {
		return bundleError("the bundle has no %s", f.entry())
	}
	if len(b.Files) > MaxFiles {
		return bundleError("the bundle has more than %d files", MaxFiles)
	}
	for p := range b.Files {
		if !ValidPath(p) {
			return bundleError("invalid file path %q", p)
		}
		if !f.allowed(p) {
			return bundleError("a %s bundle cannot contain %q", f, p)
		}
		// A file and a directory of the same name cannot both exist.
		for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
			if _, ok := b.Files[dir]; ok {
				return bundleError("%q is both a file and a directory", dir)
			}
		}
	}
	if b.Size() > maxBytes {
		return &Error{Code: CodeBundleTooLarge, Detail: fmt.Sprintf("the bundle exceeds %d bytes", maxBytes)}
	}
	return nil
}

// epoch is the modification time of every archive entry, so that the same
// bundle is always the same archive.
var epoch = time.Unix(0, 0).UTC()

// WriteTar writes the bundle as a tar archive, files in path order.
func (b Bundle) WriteTar(w io.Writer) error {
	tw := tar.NewWriter(w)
	names := make([]string, 0, len(b.Files))
	for p := range b.Files {
		names = append(names, p)
	}
	slices.Sort(names)
	for _, p := range names {
		c := b.Files[p]
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg, Name: p, Size: int64(len(c)), Mode: 0o644, ModTime: epoch, Format: tar.FormatPAX,
		}); err != nil {
			return err
		}
		if _, err := tw.Write(c); err != nil {
			return err
		}
	}
	return tw.Close()
}

// Extract reads a tar archive of format f into root and returns the number
// of files. Only regular files with ValidPath names are accepted (directory
// entries are ignored; parents are created); links, devices, duplicates,
// files a bundle of f may not contain, more than MaxFiles files or more
// than maxBytes in total are refused, and the archive must contain the
// format's entry. Extraction stops at the first problem; the caller removes
// root's directory either way.
func Extract(r io.Reader, root *os.Root, maxBytes int64, f Format) (int, error) {
	tr := tar.NewReader(r)
	seen := map[string]bool{}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return len(seen), bundleError("the archive is not a valid tar file")
		}
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return len(seen), bundleError("%q is not a regular file", h.Name)
		}
		name := h.Name
		switch {
		case !ValidPath(name):
			return len(seen), bundleError("invalid file path %q", name)
		case !f.allowed(name):
			return len(seen), bundleError("a %s bundle cannot contain %q", f, name)
		case seen[name]:
			return len(seen), bundleError("%q appears twice", name)
		case len(seen) >= MaxFiles:
			return len(seen), bundleError("the bundle has more than %d files", MaxFiles)
		case h.Size < 0 || total+h.Size > maxBytes:
			return len(seen), &Error{Code: CodeBundleTooLarge, Detail: fmt.Sprintf("the bundle exceeds %d bytes", maxBytes)}
		}
		seen[name] = true
		total += h.Size
		if err := writeFile(root, name, io.LimitReader(tr, h.Size), h.Size); err != nil {
			return len(seen), err
		}
	}
	if !seen[f.entry()] {
		return len(seen), bundleError("the bundle has no %s", f.entry())
	}
	return len(seen), nil
}

func writeFile(root *os.Root, name string, r io.Reader, size int64) error {
	if dir := path.Dir(name); dir != "." {
		if err := root.MkdirAll(dir, 0o700); err != nil {
			if errors.Is(err, fs.ErrExist) || errors.Is(err, fs.ErrInvalid) {
				return bundleError("%q is both a file and a directory", dir)
			}
			return err
		}
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return bundleError("%q is both a file and a directory", name)
		}
		return err
	}
	n, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != size {
		return bundleError("the archive is truncated")
	}
	return nil
}

func bundleError(format string, args ...any) error {
	return &Error{Code: CodeBundleInvalid, Detail: fmt.Sprintf(format, args...)}
}
