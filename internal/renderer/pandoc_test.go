package renderer_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/renderer"
)

// pngPixel is a 1×1 PNG.
const pngPixel = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="

func newDOCXFixture(t *testing.T, mod func(*renderer.Options)) *fixture {
	t.Helper()
	pandoc := rendertest.Pandoc(t)
	return newFixture(t, func(o *renderer.Options) {
		o.Pandoc, o.PandocVersion, o.PandocMaxHeap = pandoc, "pandoc "+rendertest.PandocVersion, "256m"
		if mod != nil {
			mod(o)
		}
	})
}

// doc returns a Pandoc document (JSON) with the given blocks.
func doc(blocks ...string) []byte {
	return []byte(`{"pandoc-api-version":[1,23,1,2],"meta":{},"blocks":[` + strings.Join(blocks, ",") + `]}`)
}

func para(text string) string {
	b, _ := json.Marshal(text)
	return `{"t":"Para","c":[{"t":"Str","c":` + string(b) + `}]}`
}

func image(target string) string {
	b, _ := json.Marshal(target)
	return `{"t":"Para","c":[{"t":"Image","c":[["",[],[]],[{"t":"Str","c":"alt"}],[` + string(b) + `,""]]}]}`
}

func docxBundle(document []byte, extra ...string) render.Bundle {
	b := render.Bundle{Format: render.FormatDOCX, Files: map[string][]byte{render.EntryDOCX: document}}
	for i := 0; i+1 < len(extra); i += 2 {
		b.Files[extra[i]] = []byte(extra[i+1])
	}
	return b
}

// part returns a part of a DOCX.
func part(t *testing.T, docx []byte, name string) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(docx), int64(len(docx)))
	if err != nil {
		t.Fatalf("not a ZIP: %v", err)
	}
	f, err := zr.Open(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDOCXIsReproducibleAndEscapesContent(t *testing.T) {
	t.Parallel()
	f := newDOCXFixture(t, nil)
	hostile := `</w:t></w:r><w:r><w:fldChar w:fldCharType="begin"/></w:r> DDEAUTO c:\\windows\\system32\\cmd.exe & <script>`
	b := docxBundle(doc(para(hostile), image("data:image/png;base64,"+pngPixel)))
	ctx := context.Background()
	var first, second bytes.Buffer
	if _, err := f.client.Render(ctx, b, render.Params{CreatedAt: time.Unix(1700000000, 0)}, &first); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.Render(ctx, b, render.Params{CreatedAt: time.Unix(1700000000, 0)}, &second); err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(first.Bytes()) != sha256.Sum256(second.Bytes()) {
		t.Error("the same bundle and time gave different DOCX files")
	}
	body := part(t, first.Bytes(), "word/document.xml")
	if strings.Contains(body, "<w:fldChar") || strings.Contains(body, "<script>") {
		t.Error("content became markup in the DOCX")
	}
	if !strings.Contains(body, "&lt;/w:t&gt;") || !strings.Contains(body, "DDEAUTO") {
		t.Error("the hostile text is not in the DOCX as text")
	}
	// --sandbox: Pandoc's clock is fixed; pentmax writes the dates later.
	if core := part(t, first.Bytes(), "docProps/core.xml"); !strings.Contains(core, "1970-01-01T00:00:00Z") {
		t.Errorf("the sandboxed clock is not fixed: %s", core)
	}
	if !strings.Contains(part(t, first.Bytes(), "word/_rels/document.xml.rels"), "media/") {
		t.Error("the data URI image is not embedded")
	}
	assertClean(t, f)
}

func TestDOCXRefusesRawNodes(t *testing.T) {
	t.Parallel()
	f := newDOCXFixture(t, nil)
	for name, document := range map[string][]byte{
		"block":  doc(`{"t":"RawBlock","c":["openxml","<w:p><w:r><w:t>RAW</w:t></w:r></w:p>"]}`),
		"inline": doc(`{"t":"Para","c":[{"t":"Emph","c":[{"t":"RawInline","c":["openxml","<w:r/>"]}]}]}`),
		"spaced": []byte(`{"pandoc-api-version":[1,23,1,2],"meta":{},"blocks":[{ "c" : ["openxml", "x"], "t" : "RawBlock" }]}`),
		"broken": []byte(`{"blocks":[`),
		"two":    []byte(`{} {}`),
	} {
		if e := renderErr(t, f, docxBundle(document)); e.Code != render.CodeBundleInvalid {
			t.Errorf("%s: %+v, want bundle_invalid", name, e)
		}
	}
	// "RawBlock" as text or as another member's value is fine.
	var out bytes.Buffer
	if _, err := f.client.Render(context.Background(), docxBundle(doc(para("RawBlock"), `{"t":"Para","c":[{"t":"Str","c":"t"}]}`)),
		render.Params{CreatedAt: time.Unix(0, 0)}, &out); err != nil {
		t.Fatal(err)
	}
	assertClean(t, f)
}

func TestDOCXReadsNoFiles(t *testing.T) {
	t.Parallel()
	f := newDOCXFixture(t, nil)
	secret := filepath.Join(t.TempDir(), "secret.png")
	png, _ := json.Marshal(pngPixel)
	if err := os.WriteFile(secret, png, 0o600); err != nil {
		t.Fatal(err)
	}
	// --sandbox refuses the read and --fail-if-warnings fails the render
	// instead of leaving the image out.
	for _, target := range []string{secret, "file://" + filepath.ToSlash(secret), "../../secret.png", "https://example.invalid/x.png"} {
		e := renderErr(t, f, docxBundle(doc(image(target))))
		if e.Code != render.CodeCompileError || strings.Contains(e.Diagnostics, f.workDir) {
			t.Errorf("%s: %+v, want compile_error without the work directory", target, e)
		}
	}
	assertClean(t, f)
}

func TestDOCXUsesTheReferenceDocument(t *testing.T) {
	t.Parallel()
	f := newDOCXFixture(t, nil)
	ref := referenceDocx(t, map[string]string{"Normal": "PentmaxTestFont"})
	var out bytes.Buffer
	if _, err := f.client.Render(context.Background(), docxBundle(doc(para("x")), render.ReferenceDOCX, string(ref)),
		render.Params{CreatedAt: time.Unix(0, 0)}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(part(t, out.Bytes(), "word/styles.xml"), "PentmaxTestFont") {
		t.Error("the styles of the reference document are not used")
	}
	// A broken reference document fails the render.
	if e := renderErr(t, f, docxBundle(doc(para("x")), render.ReferenceDOCX, "not a zip")); e.Code != render.CodeCompileError {
		t.Errorf("broken reference: %+v", e)
	}
}

// referenceDocx returns Pandoc's default reference document with the
// font names in styles.xml replaced (old → new).
func referenceDocx(t *testing.T, fonts map[string]string) []byte {
	t.Helper()
	cmd := exec.Command(rendertest.Pandoc(t), "--print-default-data-file", "reference.docx") //nolint:gosec,noctx // G204: the pinned test binary
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	def, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(def), int64(len(def)))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, zf := range zr.File {
		r, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		_ = r.Close()
		if zf.Name == "word/styles.xml" {
			// Give the Normal style a font of its own.
			s := string(b)
			for style, font := range fonts {
				s = strings.Replace(s, `w:styleId="`+style+`">`, `w:styleId="`+style+`"><w:rPr><w:rFonts w:ascii="`+font+`"/></w:rPr>`, 1)
			}
			b = []byte(s)
		}
		w, err := zw.Create(zf.Name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDOCXHeapLimit(t *testing.T) {
	t.Parallel()
	f := newDOCXFixture(t, func(o *renderer.Options) { o.PandocMaxHeap = "4m" })
	blocks := make([]string, 0, 20000)
	for range 20000 {
		blocks = append(blocks, para(strings.Repeat("heap ", 20)))
	}
	if e := renderErr(t, f, docxBundle(doc(blocks...))); e.Code != render.CodeKilled || !strings.Contains(e.Detail, "heap") {
		t.Errorf("%+v, want killed by the heap limit", e)
	}
	assertClean(t, f)
}

func TestDOCXWithoutPandoc(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	if e := renderErr(t, f, docxBundle(doc(para("x")))); e.Code != render.CodeUnsupported {
		t.Errorf("%+v, want unsupported", e)
	}
	v, err := f.client.Version(context.Background())
	if err != nil || v.Pandoc != "" {
		t.Errorf("version = %+v, %v", v, err)
	}
}

func TestDOCXVersion(t *testing.T) {
	t.Parallel()
	got, err := renderer.PandocVersion(context.Background(), rendertest.Pandoc(t))
	if err != nil || got != "pandoc "+rendertest.PandocVersion {
		t.Errorf("PandocVersion = %q, %v", got, err)
	}
}
