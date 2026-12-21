package refdocx

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/docx"
)

// TestBuild: the built-in reference document passes the reference check of
// template uploads, holds every part, starts with the content types and is
// the same bytes every time.
func TestBuild(t *testing.T) {
	t.Parallel()
	b := Build()
	if err := docx.Check(b, docx.Reference); err != nil {
		t.Fatalf("the built-in reference document fails the check: %v", docx.Problems(err))
	}
	if !bytes.Equal(b, Build()) {
		t.Error("two builds differ")
	}
	b[0] ^= 0xff // a copy: the next caller is unaffected
	if Build()[0] == b[0] {
		t.Error("Build returned shared bytes")
	}

	zr, err := zip.NewReader(bytes.NewReader(Build()), int64(len(Build())))
	if err != nil {
		t.Fatal(err)
	}
	if zr.File[0].Name != contentTypes {
		t.Errorf("the first entry is %q", zr.File[0].Name)
	}
	want := 0
	_ = fs.WalkDir(parts, "parts", func(_ string, d fs.DirEntry, _ error) error {
		if !d.IsDir() {
			want++
		}
		return nil
	})
	if len(zr.File) != want || want < 7 {
		t.Errorf("%d entries for %d parts", len(zr.File), want)
	}
	for _, f := range zr.File {
		if f.Method != zip.Store || !f.Modified.Equal(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%s: method %d, modified %v", f.Name, f.Method, f.Modified)
		}
	}
}
