package templates

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"path"
	"slices"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/templates/refdocx"
)

// builtinFS holds the built-in templates, one directory per template
// named like its manifest.
//
//go:embed builtin
var builtinFS embed.FS

// Builtins returns the files of the built-in templates by name.
func Builtins() map[string]map[string][]byte {
	out := map[string]map[string][]byte{}
	dirs, err := fs.ReadDir(builtinFS, "builtin")
	if err != nil {
		panic(err) // embedded at build time
	}
	for _, d := range dirs {
		files := map[string][]byte{}
		root := path.Join("builtin", d.Name())
		err := fs.WalkDir(builtinFS, root, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			b, err := builtinFS.ReadFile(p)
			files[p[len(root)+1:]] = b
			return err
		})
		if err != nil {
			panic(err)
		}
		// Every built-in template carries the built-in reference document,
		// built from its XML parts rather than checked in.
		files[report.ReferenceDOCXPath] = refdocx.Build()
		out[d.Name()] = files
	}
	return out
}

// BuiltinFor returns the files of the built-in template of a kind of
// report data (report.Kinds): default or retest. The DOCX layout takes the
// messages a template lacks from it.
func BuiltinFor(kind string) map[string][]byte {
	name := "default"
	if kind == report.KindRetest {
		name = "retest"
	}
	return Builtins()[name]
}

// InstallBuiltins installs every built-in template whose content is not a
// version yet. Several instances may start at once: the unique
// keys let one win and the others find its version. Installs are logged,
// not audited: they are part of the release.
func (s *Service) InstallBuiltins(ctx context.Context) error {
	builtins := Builtins()
	for _, name := range slices.Sorted(maps.Keys(builtins)) {
		if err := s.installBuiltin(ctx, name, builtins[name]); err != nil {
			return fmt.Errorf("installing the built-in report template %q: %w", name, err)
		}
	}
	return nil
}

func (s *Service) installBuiltin(ctx context.Context, name string, files map[string][]byte) error {
	pkg, warnings, err := Check(files, s.o.Locales)
	if err != nil {
		return err
	}
	if pkg.Manifest.Name != name {
		return fmt.Errorf("the manifest names %q", pkg.Manifest.Name)
	}
	t, err := CanonicalTar(pkg.Files)
	if err != nil {
		return err
	}
	if warnings == nil {
		warnings = []Problem{}
	}
	p := &prepared{pkg: pkg, warnings: warnings, tar: t}
	p.sum = sha256.Sum256(t)

	tid, err := s.builtinTemplate(ctx, name)
	if err != nil {
		return err
	}
	var number int
	err = s.o.Audit.Atomic(ctx, func(tx *sql.Tx, _ func(audit.Event)) error {
		q := s.q.WithTx(tx)
		if _, err := q.LockReportTemplate(ctx, tid); err != nil {
			return err
		}
		n, err := s.nextNumber(ctx, q, tid, p.sum)
		if err != nil {
			return err
		}
		if _, err := s.insertVersion(ctx, q, tid, n, p, true, id.NullID{}); err != nil {
			return err
		}
		number = n
		return nil
	})
	var dup *DuplicateError
	if errors.As(err, &dup) {
		return nil // installed before, or by another instance just now
	}
	if err != nil {
		return err
	}
	s.o.Log.InfoContext(ctx, "built-in report template installed", slog.String("name", name), slog.String("version", strconv.Itoa(number)))
	return nil
}

// builtinTemplate returns the ID of a built-in template, creating it.
func (s *Service) builtinTemplate(ctx context.Context, name string) (id.ID, error) {
	for range 2 {
		t, err := s.q.GetReportTemplateByName(ctx, name)
		if err == nil {
			if !t.Builtin {
				return id.ID{}, fmt.Errorf("an uploaded template is named %q; rename it to install the built-in one", name)
			}
			return t.ID, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return id.ID{}, err
		}
		tid, err := id.New()
		if err != nil {
			return id.ID{}, err
		}
		err = s.q.CreateReportTemplate(ctx, store.CreateReportTemplateParams{ID: tid, Name: name, Builtin: true})
		if err == nil {
			return tid, nil
		}
		if !isDuplicate(err) {
			return id.ID{}, err
		}
		// Another instance created it: read it again.
	}
	return id.ID{}, errors.New("the template could not be created")
}
