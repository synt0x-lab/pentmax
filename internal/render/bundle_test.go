package render

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidPath(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"main.typ", "data.json", "fonts/Inter-Regular.otf", "a/b/c.png", "x_y-z.1"} {
		if !ValidPath(p) {
			t.Errorf("ValidPath(%q) = false", p)
		}
	}
	for _, p := range []string{
		"", ".", "..", "../x", "a/../b", "/abs", `a\b`, ".hidden", "a/.b", "a//b", "a/", "a b", "ä.typ",
		"C:x", strings.Repeat("a", MaxPathLength+1), strings.Repeat("a/", MaxDepth) + "x",
	} {
		if ValidPath(p) {
			t.Errorf("ValidPath(%q) = true", p)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	ok := Bundle{Files: map[string][]byte{Entry: []byte("x"), "data.json": []byte("{}")}}
	if err := ok.Validate(100); err != nil {
		t.Fatal(err)
	}
	docx := Bundle{Format: FormatDOCX, Files: map[string][]byte{EntryDOCX: []byte("{}"), ReferenceDOCX: []byte("PK")}}
	if err := docx.Validate(100); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		b    Bundle
		code string
	}{
		"no entry":       {Bundle{Files: map[string][]byte{"a.typ": nil}}, CodeBundleInvalid},
		"bad path":       {Bundle{Files: map[string][]byte{Entry: nil, "../a": nil}}, CodeBundleInvalid},
		"file as dir":    {Bundle{Files: map[string][]byte{Entry: nil, "a": nil, "a/b": nil}}, CodeBundleInvalid},
		"too large":      {Bundle{Files: map[string][]byte{Entry: make([]byte, 101)}}, CodeBundleTooLarge},
		"docx no entry":  {Bundle{Format: FormatDOCX, Files: map[string][]byte{Entry: nil}}, CodeBundleInvalid},
		"docx extra":     {Bundle{Format: FormatDOCX, Files: map[string][]byte{EntryDOCX: nil, "x.png": nil}}, CodeBundleInvalid},
		"unknown format": {Bundle{Format: "odt", Files: map[string][]byte{Entry: nil}}, CodeBundleInvalid},
	} {
		err := tc.b.Validate(100)
		if CodeOf(err) != tc.code {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
		}
	}
}

func TestTarRoundTrip(t *testing.T) {
	t.Parallel()
	b := Bundle{Files: map[string][]byte{Entry: []byte("= Hi"), "data.json": []byte(`{"a":1}`), "img/logo.png": {1, 2, 3}}}
	var first, second bytes.Buffer
	if err := b.WriteTar(&first); err != nil {
		t.Fatal(err)
	}
	_ = b.WriteTar(&second)
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Error("the same bundle gave different archives")
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	n, err := Extract(&first, root, 1<<20, FormatPDF)
	if err != nil || n != 3 {
		t.Fatalf("Extract = %d, %v", n, err)
	}
	for p, want := range b.Files {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s = %q, %v", p, got, err)
		}
	}
}

func TestExtractLimits(t *testing.T) {
	t.Parallel()
	many := Bundle{Files: map[string][]byte{Entry: nil}}
	for i := range MaxFiles {
		many.Files[fmt.Sprintf("f%04d", i)] = nil
	}
	big := Bundle{Files: map[string][]byte{Entry: make([]byte, 2000)}}
	for name, tc := range map[string]struct {
		b    Bundle
		max  int64
		code string
	}{
		"files": {many, 1 << 20, CodeBundleInvalid},
		"bytes": {big, 1000, CodeBundleTooLarge},
	} {
		var buf bytes.Buffer
		_ = tc.b.WriteTar(&buf)
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		_, err = Extract(&buf, root, tc.max, FormatPDF)
		_ = root.Close()
		var e *Error
		if !errors.As(err, &e) || e.Code != tc.code {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
		}
	}
}

func TestErrorTemporary(t *testing.T) {
	t.Parallel()
	for code, want := range map[string]bool{
		CodeBusy: true, CodeUnavailable: true, CodeInternal: true,
		CodeCompileError: false, CodeTimeout: false, CodeKilled: false, CodeBundleInvalid: false, CodeUnauthorized: false,
	} {
		if got := (&Error{Code: code}).Temporary(); got != want {
			t.Errorf("%s: Temporary = %v", code, got)
		}
	}
}

func TestExtractDOCX(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		files map[string][]byte
		code  string
	}{
		"ok":          {map[string][]byte{EntryDOCX: []byte("{}"), ReferenceDOCX: []byte("PK")}, ""},
		"no entry":    {map[string][]byte{ReferenceDOCX: []byte("PK")}, CodeBundleInvalid},
		"typst entry": {map[string][]byte{EntryDOCX: nil, Entry: nil}, CodeBundleInvalid},
		"other file":  {map[string][]byte{EntryDOCX: nil, "media/x.png": nil}, CodeBundleInvalid},
	} {
		var buf bytes.Buffer
		_ = Bundle{Files: tc.files}.WriteTar(&buf)
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		_, err = Extract(&buf, root, 1<<20, FormatDOCX)
		_ = root.Close()
		if tc.code == "" && err != nil || tc.code != "" && CodeOf(err) != tc.code {
			t.Errorf("%s: %v, want %q", name, err, tc.code)
		}
	}
}
