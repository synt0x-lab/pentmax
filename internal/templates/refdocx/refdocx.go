// Package refdocx builds pentmax's built-in reference document for the
// DOCX output: a minimal Word package of styles, page set-up
// and footers, written from the readable XML parts in parts/. The built-in
// report templates carry it as docx/reference.docx; a template without a
// reference document of its own gets the one of its kind's built-in
// template, so every DOCX has these styles unless a template replaces them.
//
// The package is built, not checked in, so the reviewed text is the only
// source. It is byte-for-byte reproducible: entries in a fixed order,
// stored without compression (the output of a compressor may change with
// the Go version, which would make the built-in templates new versions)
// and dated 1980-01-01, the earliest ZIP date. Its contents are checked
// like any template's reference document when the built-in templates are
// installed (internal/docx).
package refdocx

import (
	"archive/zip"
	"bytes"
	"embed"
	"io/fs"
	"slices"
	"sync"
	"time"
)

//go:embed all:parts
var parts embed.FS

// contentTypes is the part a Word package starts with.
const contentTypes = "[Content_Types].xml"

var build = sync.OnceValue(func() []byte {
	var names []string
	err := fs.WalkDir(parts, "parts", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		names = append(names, p[len("parts/"):])
		return nil
	})
	if err != nil {
		panic(err) // embedded at build time
	}
	slices.SortFunc(names, func(a, b string) int {
		switch {
		case a == contentTypes:
			return -1
		case b == contentTypes:
			return 1
		}
		return bytes.Compare([]byte(a), []byte(b))
	})
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	epoch := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, n := range names {
		content, err := parts.ReadFile("parts/" + n)
		if err != nil {
			panic(err)
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Store, Modified: epoch})
		if err != nil {
			panic(err)
		}
		if _, err := w.Write(content); err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
})

// Build returns the built-in reference document.
func Build() []byte { return bytes.Clone(build()) }
