package checklist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/markdown"
)

// The pinned sources (builtin/NOTICE.md). A changed file must be a
// deliberate update: replace the digest, the counts and the versions.
var pinnedSources = map[string]string{
	wstgFile:                           "b86e3e98ce2646d051105be7cbe00d79b14048b3268b1e4ef7bc6697c2250f84",
	asvsFile:                           "8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311",
	masvsFile:                          "1175fe92ddb846c327b48f8efbd3fcb0148397cfb1ae0bb5a06f8c169e5e34a8",
	"builtin/LICENSE-CC-BY-SA-4.0.txt": "28a9529c7d0bb4dc51f4bf5c116a3d16ef247a052f7591466768ddf563fd1cf5",
}

func TestBuiltinSourcesArePinned(t *testing.T) {
	t.Parallel()

	for name, want := range pinnedSources {
		b, err := builtinFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s: SHA-256 %s, pinned %s (a line ending conversion changes it too)", name, got, want)
		}
		notice, err := builtinFS.ReadFile("builtin/NOTICE.md")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(notice), want) {
			t.Errorf("builtin/NOTICE.md does not name the digest of %s", name)
		}
	}
	// Every embedded file is either a pinned source or the notice.
	entries, err := builtinFS.ReadDir("builtin")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if _, ok := pinnedSources["builtin/"+e.Name()]; !ok && e.Name() != "NOTICE.md" {
			t.Errorf("builtin/%s is neither pinned nor the notice", e.Name())
		}
	}
}

// TestImageShipsTheNotice keeps the attribution and the license text in the
// application image (CC BY-SA 4.0 section 3(a)).
func TestImageShipsTheNotice(t *testing.T) {
	t.Parallel()

	b, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	want := "COPY internal/checklist/builtin/NOTICE.md internal/checklist/builtin/LICENSE-CC-BY-SA-4.0.txt /usr/share/doc/pentmax/checklists/"
	if !strings.Contains(string(b), want) {
		t.Errorf("the Dockerfile lacks %q", want)
	}
}

// sourceIDs reads the identifiers straight from the checked-in file with a
// pattern, independently of the converter, in file order.
func sourceIDs(t *testing.T, file, pattern string) [][]string {
	t.Helper()
	b, err := builtinFS.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(pattern).FindAllStringSubmatch(string(b), -1)
}

func refsOf(c Content) []string {
	var out []string
	for _, s := range c.Sections {
		for _, it := range s.Items {
			out = append(out, it.Ref)
		}
	}
	return out
}

func builtinByKey(t *testing.T) map[string]Builtin {
	t.Helper()
	list, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Builtin{}
	for _, b := range list {
		if _, dup := out[b.Key]; dup {
			t.Fatalf("key %s twice", b.Key)
		}
		out[b.Key] = b
	}
	return out
}

func TestBuiltinsMatchTheirSources(t *testing.T) {
	t.Parallel()

	got := builtinByKey(t)

	var wstg []string
	for _, m := range sourceIDs(t, wstgFile, `"id":\s*"(WSTG-[A-Z]+-\d+)"`) {
		wstg = append(wstg, m[1])
	}
	asvs := map[int][]string{}
	for _, m := range sourceIDs(t, asvsFile, `"req_id":\s*"(V[\d.]+)",\s*"req_description":\s*"(?:[^"\\]|\\.)*",\s*"L":\s*"([123])"`) {
		for level := int(m[2][0] - '0'); level <= 3; level++ {
			asvs[level] = append(asvs[level], m[1])
		}
	}
	var masvs []string
	for _, m := range sourceIDs(t, masvsFile, `(?m)^\s+- id: (MASVS-[A-Z]+-\d+)$`) {
		masvs = append(masvs, m[1])
	}

	for _, tc := range []struct {
		key      string
		items    int
		sections int
		refs     []string
	}{
		{"owasp-wstg", 136, 13, wstg},
		{"owasp-asvs-5-l1", 70, 0, asvs[1]},
		{"owasp-asvs-5-l2", 253, 0, asvs[2]},
		{"owasp-asvs-5-l3", 345, 17, asvs[3]},
		{"owasp-masvs-2", 24, 8, masvs},
	} {
		b, ok := got[tc.key]
		if !ok {
			t.Errorf("no built-in %s", tc.key)
			continue
		}
		if n := b.Content.ItemCount(); n != tc.items || len(tc.refs) != tc.items {
			t.Errorf("%s: %d items, %d identifiers in the source, want %d", tc.key, n, len(tc.refs), tc.items)
		}
		if tc.sections > 0 && len(b.Content.Sections) != tc.sections {
			t.Errorf("%s: %d sections, want %d", tc.key, len(b.Content.Sections), tc.sections)
		}
		if refs := refsOf(b.Content); !slices.Equal(refs, tc.refs) {
			t.Errorf("%s: the items' identifiers differ from the source's", tc.key)
		}
	}
	if len(got) != 5 {
		t.Errorf("%d built-ins, want 5", len(got))
	}
}

func TestBuiltinsAreValidTemplates(t *testing.T) {
	t.Parallel()

	list, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) > MaxBuiltins {
		t.Errorf("%d built-ins, at most %d", len(list), MaxBuiltins)
	}
	for _, b := range list {
		in := TemplateInput{Name: b.Name, Description: b.Description, Content: b.Content}
		norm, err := normalize(in)
		if err != nil {
			t.Errorf("%s: %v", b.Key, err)
			continue
		}
		// Built-ins are stored as built, so normalizing must not change them.
		want, _ := json.Marshal(in)
		if have, _ := json.Marshal(norm); string(have) != string(want) {
			t.Errorf("%s: normalizing changes the template", b.Key)
		}
		docs, err := parseGuidance(context.Background(), "test", norm.Content)
		if err != nil {
			t.Errorf("%s: guidance: %v", b.Key, err)
			continue
		}
		// Every item links to its source, as an https link.
		i := 0
		for _, s := range b.Content.Sections {
			for _, it := range s.Items {
				var n markdown.Node
				if err := json.Unmarshal(docs[i], &n); err != nil {
					t.Fatal(err)
				}
				if links := linkTargets(n); len(links) == 0 || !strings.HasPrefix(links[len(links)-1], "https://") {
					t.Errorf("%s %s: no source link (%v)", b.Key, it.Ref, links)
				}
				i++
			}
		}
		for _, want := range []string{"OWASP", b.Source.URL, builtinLicense, builtinLicenseURL, "without warranties", "Adapted"} {
			if !strings.Contains(b.Description, want) {
				t.Errorf("%s: the description lacks %q", b.Key, want)
			}
		}
		if b.Source.Name == "" || b.Source.Version == "" || b.Source.License != builtinLicense ||
			!strings.HasPrefix(b.Source.URL, "https://") {
			t.Errorf("%s: incomplete source %+v", b.Key, b.Source)
		}
	}
}

func linkTargets(n markdown.Node) []string {
	var out []string
	if n.Href != "" {
		out = append(out, n.Href)
	}
	for _, c := range n.Children {
		out = append(out, linkTargets(c)...)
	}
	return out
}

func TestLongASVSRequirementsKeepTheirText(t *testing.T) {
	t.Parallel()

	reqs, err := readASVS()
	if err != nil {
		t.Fatal(err)
	}
	full := map[string]string{}
	for _, r := range reqs {
		full[r.ID] = strings.TrimSpace(r.Description)
	}
	b := builtinByKey(t)["owasp-asvs-5-l3"]
	shortened := 0
	for _, s := range b.Content.Sections {
		for _, it := range s.Items {
			text := full[it.Ref]
			if it.Title == text {
				if strings.Contains(it.Guidance, text) {
					t.Errorf("%s: the full text is repeated in the guidance", it.Ref)
				}
				continue
			}
			shortened++
			if !strings.HasSuffix(it.Title, "…") || !strings.HasPrefix(text, strings.TrimSuffix(it.Title, "…")) {
				t.Errorf("%s: title %q is not a prefix of the requirement", it.Ref, it.Title)
			}
			if !strings.HasPrefix(it.Guidance, text+"\n\n") {
				t.Errorf("%s: the guidance does not start with the full requirement", it.Ref)
			}
		}
	}
	if shortened != 82 {
		t.Errorf("%d titles shortened, the source has 82 requirements over %d characters", shortened, MaxItemTitle)
	}
}

func TestShorten(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   string
		max  int
		want string
		cut  bool
	}{
		{"short", 10, "short", false},
		{"exactly ten", 11, "exactly ten", false},
		{"one two three four", 12, "one two…", true},
		{"one two, three", 10, "one two…", true},
		{"averyveryverylongword", 8, "averyve…", true},
		{"äöü äöü äöü", 6, "äöü…", true},
	} {
		got, cut := shorten(tc.in, tc.max)
		if got != tc.want || cut != tc.cut {
			t.Errorf("shorten(%q, %d) = %q, %v; want %q, %v", tc.in, tc.max, got, cut, tc.want, tc.cut)
		}
		if utf8.RuneCountInString(got) > tc.max {
			t.Errorf("shorten(%q, %d) = %q is too long", tc.in, tc.max, got)
		}
	}
}
