package vulnatrix

import (
	"errors"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// FuzzParse feeds mutated datasets and schemas to the parser, with checksums
// that fit: it must never panic, a refusal must be a FileError, and what it
// accepts must be usable as a template.
func FuzzParse(f *testing.F) {
	good := release(f)
	// The whole dataset is too large to mutate well: one finding is enough.
	const one = `{"schemaVersion":"1.0.0","datasetVersion":"0.1.0","generatedAt":"2026-01-01T00:00:00Z","cweVersion":"5.0","findings":[` +
		`{"id":"VX-A-01","title":"T","summary":"S","description":"D","impact":"I","remediation":"R",` +
		`"references":[{"title":"t","url":"https://a.test/?a&amp;b"}],"cwe":{"primary":693,"related":[79],"rationale":"r"},` +
		`"typicalCvss":{"vector":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","rationale":"r"},` +
		`"review":{"status":"draft"},"retired":{"since":"0.1.0","reason":"r","replacedBy":"VX-A-02"}}]}`
	f.Add([]byte(one), []byte(laxSchema))
	f.Add([]byte(one), good.Schema)
	f.Add([]byte(one), []byte(`{"$schema":"`+draft+`","$ref":"#/$defs/a","$defs":{"a":{"allOf":[{"$ref":"#/$defs/b"}]},"b":{"type":"object"}}}`))
	f.Fuzz(func(t *testing.T, dataset, schema []byte) {
		r, err := Parse(signed(dataset, schema))
		if err != nil {
			var fe *FileError
			if !errors.As(err, &fe) || fe.File == "" || fe.Reason == "" {
				t.Fatalf("err = %v", err)
			}
			if _, ok := validate.Line(fe.Path, 0, 200); !ok {
				t.Fatalf("path = %q", fe.Path)
			}
			return
		}
		if _, err := VerifyCommand(r.Version); err != nil {
			t.Fatal(err)
		}
		for _, it := range r.Items {
			if _, ok := validate.Line(it.Text.Title, 1, findings.MaxTitle); !ok {
				t.Fatalf("title %q", it.Text.Title)
			}
			for _, s := range []string{it.Text.Description, it.Text.Impact, it.Text.Recommendation, it.Text.References} {
				if got, ok := validate.Markdown(s, findings.MaxMarkdown); !ok || got != s {
					t.Fatalf("text %q is not stored as it is", s)
				}
			}
			if _, ok := cwe.Lookup(it.CWE); !ok && it.CWE != 0 {
				t.Fatalf("CWE %d", it.CWE)
			}
		}
	})
}
