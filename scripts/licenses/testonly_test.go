package main

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// testOnlyModule is a module for tests. It must not be part of a program.
const testOnlyModule = "github.com/synt0x-lab/gohardenx"

// TestTestOnlyModuleIsNotShipped fails when a published program contains
// testOnlyModule, or when any package imports it outside a _test.go file, also with
// the build tag of the integration tests.
func TestTestOnlyModuleIsNotShipped(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs go list")
	}
	root := filepath.Join("..", "..")

	// The same list that the license notices are written from.
	comps, err := goComponents(t.Context(), root, []string{"./cmd/..."}, strings.Split(defaultTargets, ","))
	if err != nil {
		t.Fatal(err)
	}
	named := func(name string) func(component) bool {
		return func(c component) bool { return c.Name == name }
	}
	if !slices.ContainsFunc(comps, named("github.com/go-sql-driver/mysql")) {
		t.Fatal("the list of modules lacks the database driver, so it is not complete")
	}
	if slices.ContainsFunc(comps, named(testOnlyModule)) {
		t.Errorf("a program in cmd contains %s", testOnlyModule)
	}

	for _, tags := range []string{"", "integration"} {
		cmd := exec.CommandContext(t.Context(), "go", "list", "-tags="+tags, //nolint:gosec // The tags are the two above.
			"-f", `{{.ImportPath}}: {{join .Imports " "}}`, "./...")
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list with the tags %q: %v", tags, err)
		}
		if !strings.Contains(string(out), "/cmd/pentmax: ") {
			t.Fatalf("go list with the tags %q lacks cmd/pentmax", tags)
		}
		for line := range strings.Lines(string(out)) {
			if pkg, imports, _ := strings.Cut(line, ": "); strings.Contains(imports, testOnlyModule) {
				t.Errorf("with the tags %q, %s imports %s outside of tests", tags, pkg, testOnlyModule)
			}
		}
	}
}
