package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// operatorDocs are the documents operators follow literally; a variable
// they name that pentmax does not read would be silently ignored, or worse,
// refused at start.
var operatorDocs = []string{
	"deploy/README.md",
	"docs/security/hardening.md",
	"SECURITY.md",
	"deploy/pentmax.env.example",
}

// envRef matches a PENTMAX_ variable; a trailing "*" names a family
// (PENTMAX_STORAGE_S3_*).
var envRef = regexp.MustCompile(`PENTMAX_[A-Z0-9_]*[A-Z0-9](_\*)?`)

// TestOperatorDocsNameKnownVariables fails when an operator document names a
// PENTMAX_ variable that is neither a configuration key nor a variable of
// the Compose stack, the Taskfile or a command (the command-line client's
// PENTMAX_URL, for example).
func TestOperatorDocsNameKnownVariables(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	known := map[string]bool{EnvConfigFile: true}
	for _, k := range Keys() {
		known[k.Env] = true
	}
	addRefs := func(b []byte) {
		for _, m := range envRef.FindAllString(string(b), -1) {
			known[strings.TrimSuffix(m, "*")] = true
		}
	}
	for _, f := range []string{"deploy/compose.yaml", "deploy/.env.example", "Taskfile.yml"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		addRefs(b)
	}
	// Variables the commands read themselves, outside the configuration.
	quoted := regexp.MustCompile(`"PENTMAX_[A-Z0-9_]+"`)
	err := filepath.WalkDir(filepath.Join(root, "cmd"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304/G122: files of this repository.
		if err != nil {
			return err
		}
		for _, m := range quoted.FindAllString(string(b), -1) {
			known[strings.Trim(m, `"`)] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(known))
	for k := range known {
		names = append(names, k)
	}

	for _, doc := range operatorDocs {
		b, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range envRef.FindAllString(string(b), -1) {
			if family, ok := strings.CutSuffix(m, "*"); ok {
				if !slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, family) }) {
					t.Errorf("%s: no variable starts with %s", doc, family)
				}
				continue
			}
			if !known[m] {
				t.Errorf("%s names %s, which pentmax does not read", doc, m)
			}
		}
	}
}

// TestPentmaxEnvExampleSuggestionsAreValid loads every suggestion of
// deploy/pentmax.env.example at once: a suggested value out of its range
// would make pentmax refuse to start for an operator who follows the
// hardening guide.
func TestPentmaxEnvExampleSuggestionsAreValid(t *testing.T) {
	t.Parallel()

	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "pentmax.env.example"))
	if err != nil {
		t.Fatal(err)
	}
	var environ, names []string
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
		if name, _, ok := strings.Cut(line, "="); ok && strings.HasPrefix(name, EnvPrefix) {
			// A suggested secret file is a path inside the container.
			if strings.HasSuffix(name, fileSuffix) {
				path := filepath.Join(t.TempDir(), "secret")
				if err := os.WriteFile(path, []byte("placeholder-secret\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				line = name + "=" + path
			}
			environ = append(environ, line)
			names = append(names, name)
		}
	}
	if len(environ) == 0 {
		t.Fatal("no suggestions found")
	}
	cfg, err := Load(Source{Environ: environ})
	if err != nil {
		t.Fatalf("loading the suggestions: %v", err)
	}
	// The other checks (keys, database passwords) need files the test does
	// not have; only problems of the suggested keys count.
	verr := cfg.Validate(PurposeServe)
	if verr == nil {
		return
	}
	for _, k := range Keys() {
		if slices.Contains(names, k.Env) && (strings.Contains(verr.Error(), k.Path) || strings.Contains(verr.Error(), k.Env)) {
			t.Errorf("suggested %s is refused: %v", k.Env, verr)
		}
	}
}
