package migrations

import (
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	namePattern        = regexp.MustCompile(`^(\d{5})_[a-z0-9]+(?:_[a-z0-9]+)*\.sql$`)
	createTablePattern = regexp.MustCompile(`(?is)CREATE\s+TABLE\b.*?;`)
	upMarker           = regexp.MustCompile(`(?m)^-- \+goose Up\s*$`)
	downMarker         = regexp.MustCompile(`(?m)^-- \+goose Down\s*$`)
	commentLine        = regexp.MustCompile(`(?m)^\s*--.*$`)
)

func files(t *testing.T) []string {
	t.Helper()
	names, err := fs.Glob(FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		t.Fatal("no migrations embedded")
	}
	return names // fs.Glob returns names in lexical order
}

func TestMigrationNamesAreSequential(t *testing.T) {
	t.Parallel()

	versions := map[int]string{}
	for _, name := range files(t) {
		m := namePattern.FindStringSubmatch(name)
		if m == nil {
			t.Errorf("%s: name must match %s", name, namePattern)
			continue
		}
		v, _ := strconv.Atoi(m[1])
		versions[v] = name
	}
	for _, g := range Go {
		m := namePattern.FindStringSubmatch(g.Name + ".sql")
		if m == nil {
			t.Errorf("Go migration %q: name must match %s without .sql", g.Name, namePattern)
			continue
		}
		if v, _ := strconv.Atoi(m[1]); int64(v) != g.Version {
			t.Errorf("Go migration %q: name says version %d, field says %d", g.Name, v, g.Version)
		}
		if other, dup := versions[int(g.Version)]; dup {
			t.Errorf("Go migration %q: version %d already used by %s", g.Name, g.Version, other)
		}
		versions[int(g.Version)] = g.Name
	}
	for v := 1; v <= len(versions); v++ {
		if _, ok := versions[v]; !ok {
			t.Errorf("version %d is missing (versions are sequential without gaps): %v", v, versions)
		}
	}
}

func TestGoMigrationsAreReversibleAndTriggerOnly(t *testing.T) {
	t.Parallel()

	for _, g := range Go {
		if len(g.Up) == 0 || len(g.Down) == 0 {
			t.Errorf("%s: needs Up and Down statements", g.Name)
		}
		// Go migrations exist only for what sqlc cannot parse; everything
		// else belongs in a reviewed .sql file that sqlc also reads.
		for _, stmt := range append(slices.Clone(g.Up), g.Down...) {
			s := strings.ToUpper(strings.Join(strings.Fields(stmt), " "))
			if !strings.HasPrefix(s, "CREATE TRIGGER ") && !strings.HasPrefix(s, "DROP TRIGGER ") {
				t.Errorf("%s: only CREATE/DROP TRIGGER belong in Go migrations: %q", g.Name, stmt)
			}
		}
	}
}

func TestMigrationsHaveUpAndDown(t *testing.T) {
	t.Parallel()

	for _, name := range files(t) {
		b, err := fs.ReadFile(FS, name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		up := upMarker.FindStringIndex(src)
		down := downMarker.FindStringIndex(src)
		switch {
		case up == nil:
			t.Errorf("%s: missing '-- +goose Up'", name)
		case down == nil:
			t.Errorf("%s: missing '-- +goose Down' (every migration must be reversible)", name)
		case down[0] < up[0]:
			t.Errorf("%s: Down section must follow the Up section", name)
		case strings.TrimSpace(src[down[1]:]) == "":
			t.Errorf("%s: Down section is empty", name)
		}
	}
}

func TestCreateTableStatesEngineAndCharset(t *testing.T) {
	t.Parallel()

	required := []string{"ENGINE = InnoDB", "DEFAULT CHARSET = utf8mb4", "COLLATE = utf8mb4_0900_ai_ci"}
	for _, name := range files(t) {
		b, err := fs.ReadFile(FS, name)
		if err != nil {
			t.Fatal(err)
		}
		// Comments may hold semicolons; only statements count.
		code := commentLine.ReplaceAllString(string(b), "")
		for i, stmt := range createTablePattern.FindAllString(code, -1) {
			normalized := strings.Join(strings.Fields(stmt), " ")
			for _, want := range required {
				if !strings.Contains(normalized, want) {
					t.Errorf("%s: CREATE TABLE #%d lacks %q", name, i+1, want)
				}
			}
		}
	}
}

func ExampleFS() {
	names, _ := fs.Glob(FS, "*.sql")
	fmt.Println(names[0])
	// Output: 00001_instance.sql
}
