package report

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
)

// Paths pentmax fills in every bundle; a template may not use them.
const (
	// DataFile is the report data (Data as JSON).
	DataFile = "data.json"
	// LibraryDir holds the pentmax Typst library (LibraryFile).
	LibraryDir = "pentmax"
	// LibraryFile renders document trees; templates import it.
	LibraryFile = LibraryDir + "/doc.typ"
	// EvidenceDir holds the evidence renditions named by Image.Path.
	EvidenceDir = "evidence"
)

//go:embed typst/pentmax/*.typ
var libraryFS embed.FS

// Library returns the files of the pentmax Typst library (LibraryFile,
// I18nFile) by bundle path.
func Library() map[string][]byte {
	out := map[string][]byte{}
	for _, p := range []string{LibraryFile, I18nFile} {
		b, err := libraryFS.ReadFile("typst/" + p)
		if err != nil {
			panic(err) // embedded at build time
		}
		out[p] = b
	}
	return out
}

// TemplateError rejects the files of a template.
type TemplateError struct{ Detail string }

func (e *TemplateError) Error() string { return "invalid report template: " + e.Detail }

// EvidenceOpener opens evidence renditions of findings and of retest
// results (attachments.Service).
type EvidenceOpener interface {
	OpenEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid, vid id.ID, preview bool) (*attachments.Download, error)
	OpenRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, rid, fid, vid id.ID, preview bool) (*attachments.Download, error)
}

// Bundler assembles render bundles.
type Bundler struct {
	evidence EvidenceOpener
	maxBytes int64
}

// NewBundler returns a Bundler; maxBytes is the renderer's bundle limit
// (renderer.max_bundle_bytes).
func NewBundler(evidence EvidenceOpener, maxBytes int64) *Bundler {
	return &Bundler{evidence: evidence, maxBytes: maxBytes}
}

// Bundle assembles the render bundle of a snapshot: the template's files
// (with its main.typ and catalogs), data.json, the pentmax library, the
// catalog resolved for the data's locale and the evidence
// renditions. Reading a rendition is not audited, like a preview in the UI;
// the report version that uses the bundle is.
func (b *Bundler) Bundle(ctx context.Context, sc policy.InternalScope, a audit.Actor, s *Snapshot, template map[string][]byte) (render.Bundle, error) {
	if err := checkTemplate(template); err != nil {
		return render.Bundle{}, err
	}
	data, err := s.JSON()
	if err != nil {
		return render.Bundle{}, err
	}
	catalog, _, err := ResolveCatalog(template, s.Locale())
	if err != nil {
		return render.Bundle{}, err
	}
	out := render.Bundle{Files: make(map[string][]byte, len(template)+len(s.images)+4)}
	for p, c := range template {
		if p != ReferenceDOCXPath { // for the DOCX output only
			out.Files[p] = c
		}
	}
	out.Files[DataFile] = data
	maps.Copy(out.Files, Library())
	out.Files[CatalogFile] = catalog
	size := out.Size()
	if size > b.maxBytes {
		return render.Bundle{}, ErrTooLarge
	}
	for _, img := range s.images {
		content, err := b.image(ctx, sc, a, s.EngagementID, img, b.maxBytes-size)
		if err != nil {
			return render.Bundle{}, err
		}
		out.Files[img.path] = content
		size += int64(len(content))
	}
	if err := out.Validate(b.maxBytes); err != nil {
		var re *render.Error
		if errors.As(err, &re) && re.Code == render.CodeBundleTooLarge {
			return render.Bundle{}, ErrTooLarge
		}
		return render.Bundle{}, err
	}
	return out, nil
}

func (b *Bundler) image(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, img imageRef, budget int64) ([]byte, error) {
	if img.content != nil { // sample data
		if int64(len(img.content)) > budget {
			return nil, ErrTooLarge
		}
		return img.content, nil
	}
	var d *attachments.Download
	var err error
	if img.retestID.IsZero() {
		d, err = b.evidence.OpenEvidence(ctx, sc, a, eid, img.findingID, img.evidenceID, true)
	} else {
		d, err = b.evidence.OpenRetestEvidence(ctx, sc, a, eid, img.retestID, img.findingID, img.evidenceID, true)
	}
	if errors.Is(err, attachments.ErrNotFound) {
		return nil, ErrChanged
	}
	if err != nil {
		return nil, fmt.Errorf("opening evidence image: %w", err)
	}
	defer func() { _ = d.Close() }()
	if d.ContentType != img.contentType {
		return nil, fmt.Errorf("evidence image of type %q, expected %q", d.ContentType, img.contentType)
	}
	if d.Size > budget {
		return nil, ErrTooLarge
	}
	var buf bytes.Buffer
	buf.Grow(int(d.Size))
	if _, err := io.Copy(&buf, io.LimitReader(d, budget+1)); err != nil {
		return nil, fmt.Errorf("reading evidence image: %w", err)
	}
	if int64(buf.Len()) > budget {
		return nil, ErrTooLarge
	}
	return buf.Bytes(), nil
}

// checkTemplate refuses template files that are not valid bundle paths,
// that use the paths pentmax fills, or a template without main.typ or
// without its en catalog.
func checkTemplate(files map[string][]byte) error {
	for _, p := range []string{render.Entry, CatalogPath(FallbackLocale)} {
		if _, ok := files[p]; !ok {
			return &TemplateError{Detail: "no " + p}
		}
	}
	for p := range files {
		switch {
		case !render.ValidPath(p):
			return &TemplateError{Detail: fmt.Sprintf("invalid file path %q", p)}
		case Reserved(p):
			return &TemplateError{Detail: fmt.Sprintf("%q is reserved for pentmax", p)}
		}
	}
	return nil
}

// Reserved reports whether a bundle path is one pentmax fills, which a
// template may not use.
func Reserved(p string) bool {
	return p == DataFile || p == LibraryDir || strings.HasPrefix(p, LibraryDir+"/") ||
		p == EvidenceDir || strings.HasPrefix(p, EvidenceDir+"/")
}

// MarshalData returns data.json (Data or RetestData): compact JSON in field
// order, without HTML escaping (the renderer reads it as data; nothing
// interprets markup).
func MarshalData(d any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, fmt.Errorf("encoding report data: %w", err)
	}
	return buf.Bytes(), nil
}
