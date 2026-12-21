package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// apacheDirs are the packages pentmax-cli consists of. They are licensed under the
// Apache License 2.0, the rest of the repository under the AGPL-3.0.
var apacheDirs = []string{
	"cmd/pentmax-cli",
	"internal/api/internalclient",
	"internal/buildinfo",
	"internal/id",
}

// TestApacheLicenseBoundary fails when pentmax-cli imports a package of the module
// outside the Apache-2.0 directories, which would put AGPL code into the client,
// and when one of those directories lacks its LICENSE file.
func TestApacheLicenseBoundary(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	const module = "github.com/synt0x-lab/pentmax/"
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		rel, ok := strings.CutPrefix(line, module)
		if !ok {
			continue // a third-party module; its license is checked by scripts/licenses
		}
		if !slices.Contains(apacheDirs, rel) {
			t.Errorf("pentmax-cli imports %s, which is not licensed under the Apache License 2.0; "+
				"move the code into an Apache directory or license it so", rel)
		}
	}

	apache, err := os.ReadFile(filepath.Join(root, "scripts", "licenses", "texts", "Apache-2.0.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range apacheDirs {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dir), "LICENSE"))
		if err != nil {
			t.Errorf("%s: %v", dir, err)
			continue
		}
		if !bytes.Equal(got, apache) {
			t.Errorf("%s/LICENSE is not the Apache License 2.0 text", dir)
		}
	}
}
