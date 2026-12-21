package db

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The call-graph check of the query scope: a
// query exempt from the scope predicate because it is keyed by an object
// that a scoped query locked before carries
//
//	-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
//
// and every Go function that calls it must reach one of the named queries:
// itself or through its callees, or else every function that calls it must
// (recursively). The check is about presence, not order or transaction; the
// real-stack tests cover those (threat model, "Query scoping").
//
// The call graph is built from the syntax alone (go/parser, no type
// checker): calls of a function of the same package, of an imported
// package's function, of a method on the receiver, and of a method on a
// receiver field whose type is a struct of an analyzed package. Calls
// through interfaces and function values are not followed; a function only
// reached that way counts as an entry point and must reach the lock itself,
// which errs on the strict side.

// modulePath is the import path of the repository's Go module.
const modulePath = "github.com/synt0x-lab/pentmax"

// storeImport is the package of the generated queries.
const storeImport = modulePath + "/internal/db/store"

type funcKey string // "dir.Name" or "dir.Recv.Name"

type funcNode struct {
	key     funcKey
	pos     string
	calls   []funcKey
	queries []string
}

type callGraph struct {
	funcs   map[funcKey]*funcNode
	callers map[funcKey][]funcKey
}

// goPackage is one directory of Go files under analysis.
type goPackage struct {
	dir   string // slash-separated, relative to the repository root
	files []*ast.File
	// fields maps "Type" to its fields' type names: "dir.Type" for a struct
	// of an analyzed package, storeQueries for *store.Queries.
	fields map[string]map[string]string
}

const storeQueries = "*store.Queries"

// buildCallGraph parses the non-test Go files of internal/ and cmd/ (the
// generated store excluded) under root, the repository root.
func buildCallGraph(t *testing.T, root string, queries map[string]bool) *callGraph {
	t.Helper()
	fset := token.NewFileSet()
	pkgs := map[string]*goPackage{}
	for _, top := range []string{"internal", "cmd"} {
		if _, err := os.Stat(filepath.Join(root, top)); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				return err
			}
			dir := filepath.ToSlash(rel)
			if dir == "internal/db/store" {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			if pkgs[dir] == nil {
				pkgs[dir] = &goPackage{dir: dir, fields: map[string]map[string]string{}}
			}
			pkgs[dir].files = append(pkgs[dir].files, f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// Pass 1: struct fields and the functions that exist.
	g := &callGraph{funcs: map[funcKey]*funcNode{}, callers: map[funcKey][]funcKey{}}
	for _, p := range pkgs {
		for _, f := range p.files {
			imports := fileImports(f)
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						ts, ok := spec.(*ast.TypeSpec)
						if !ok {
							continue
						}
						st, ok := ts.Type.(*ast.StructType)
						if !ok {
							continue
						}
						fields := map[string]string{}
						for _, fl := range st.Fields.List {
							typ := typeName(p.dir, imports, fl.Type)
							for _, n := range fl.Names {
								fields[n.Name] = typ
							}
						}
						p.fields[ts.Name.Name] = fields
					}
				case *ast.FuncDecl:
					k := declKey(p.dir, d)
					g.funcs[k] = &funcNode{key: k, pos: fset.Position(d.Pos()).String()}
				}
			}
		}
	}

	// Pass 2: the calls in every function body (closures included).
	for _, p := range pkgs {
		for _, f := range p.files {
			imports := fileImports(f)
			for _, decl := range f.Decls {
				d, ok := decl.(*ast.FuncDecl)
				if !ok || d.Body == nil {
					continue
				}
				n := g.funcs[declKey(p.dir, d)]
				recvName, recvType := receiver(d)
				qvars := map[string]bool{}
				addQueryParams(qvars, imports, d.Type)
				ast.Inspect(d.Body, func(node ast.Node) bool {
					switch x := node.(type) {
					case *ast.FuncLit:
						addQueryParams(qvars, imports, x.Type)
					case *ast.AssignStmt:
						for i, rhs := range x.Rhs {
							if isStoreNew(rhs, imports) && i < len(x.Lhs) {
								if id, ok := x.Lhs[i].(*ast.Ident); ok {
									qvars[id.Name] = true
								}
							}
						}
					case *ast.SelectorExpr:
						// A query used as a method value (q.PurgeFindings in a list)
						// counts like a call.
						if id, ok := x.X.(*ast.Ident); ok && qvars[id.Name] && queries[x.Sel.Name] && !slices.Contains(n.queries, x.Sel.Name) {
							n.queries = append(n.queries, x.Sel.Name)
						}
					case *ast.CallExpr:
						resolveCall(g, pkgs, p, imports, n, recvName, recvType, qvars, queries, x)
					}
					return true
				})
			}
		}
	}
	for k, n := range g.funcs {
		for _, c := range n.calls {
			g.callers[c] = append(g.callers[c], k)
		}
	}
	return g
}

func resolveCall(g *callGraph, pkgs map[string]*goPackage, p *goPackage, imports map[string]string, n *funcNode,
	recvName, recvType string, qvars, queries map[string]bool, call *ast.CallExpr,
) {
	edge := func(k funcKey) {
		if _, ok := g.funcs[k]; ok && !slices.Contains(n.calls, k) {
			n.calls = append(n.calls, k)
		}
	}
	query := func(name string) {
		if queries[name] && !slices.Contains(n.queries, name) {
			n.queries = append(n.queries, name)
		}
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		edge(funcKey(p.dir + "." + fun.Name))
	case *ast.SelectorExpr:
		name := fun.Sel.Name
		switch x := fun.X.(type) {
		case *ast.Ident:
			switch {
			case qvars[x.Name]:
				query(name)
			case x.Name == recvName && recvType != "":
				edge(funcKey(p.dir + "." + recvType + "." + name))
			case imports[x.Name] != "":
				edge(funcKey(strings.TrimPrefix(imports[x.Name], modulePath+"/") + "." + name))
			}
		case *ast.CallExpr:
			if isStoreNew(x, imports) {
				query(name)
			}
		case *ast.SelectorExpr:
			// recv.field.Method(...)
			base, ok := x.X.(*ast.Ident)
			if !ok || base.Name != recvName || recvType == "" {
				return
			}
			typ := p.fields[recvType][x.Sel.Name]
			switch {
			case typ == storeQueries:
				query(name)
			case typ != "":
				dir, tname, _ := strings.Cut(typ, "|")
				if pkgs[dir] != nil {
					edge(funcKey(dir + "." + tname + "." + name))
				}
			}
		}
	}
}

// fileImports maps the names under which a file refers to the module's own
// packages to their import paths.
func fileImports(f *ast.File) map[string]string {
	out := map[string]string{}
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || !strings.HasPrefix(path, modulePath+"/") {
			continue
		}
		name := path[strings.LastIndex(path, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		out[name] = path
	}
	return out
}

// typeName names a field type: storeQueries, "dir|Type" for a named type of
// the module (pointer or not), or "".
func typeName(dir string, imports map[string]string, e ast.Expr) string {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	switch x := e.(type) {
	case *ast.Ident:
		return dir + "|" + x.Name
	case *ast.SelectorExpr:
		pkg, ok := x.X.(*ast.Ident)
		if !ok || imports[pkg.Name] == "" {
			return ""
		}
		if imports[pkg.Name] == storeImport && x.Sel.Name == "Queries" {
			return storeQueries
		}
		return strings.TrimPrefix(imports[pkg.Name], modulePath+"/") + "|" + x.Sel.Name
	}
	return ""
}

func isStoreQueries(imports map[string]string, e ast.Expr) bool {
	s, ok := e.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := s.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && imports[pkg.Name] == storeImport && sel.Sel.Name == "Queries"
}

func addQueryParams(qvars map[string]bool, imports map[string]string, ft *ast.FuncType) {
	if ft.Params == nil {
		return
	}
	for _, fl := range ft.Params.List {
		if isStoreQueries(imports, fl.Type) {
			for _, n := range fl.Names {
				qvars[n.Name] = true
			}
		}
	}
}

func isStoreNew(e ast.Expr, imports map[string]string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && imports[pkg.Name] == storeImport && sel.Sel.Name == "New"
}

func receiver(d *ast.FuncDecl) (name, typ string) {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return "", ""
	}
	r := d.Recv.List[0]
	e := r.Type
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	if ix, ok := e.(*ast.IndexExpr); ok {
		e = ix.X
	}
	if id, ok := e.(*ast.Ident); ok {
		typ = id.Name
	}
	if len(r.Names) > 0 {
		name = r.Names[0].Name
	}
	return name, typ
}

func declKey(dir string, d *ast.FuncDecl) funcKey {
	if _, typ := receiver(d); typ != "" {
		return funcKey(dir + "." + typ + "." + d.Name.Name)
	}
	return funcKey(dir + "." + d.Name.Name)
}

// reaches reports whether k calls one of the queries in want, itself or
// through its callees.
func (g *callGraph) reaches(k funcKey, want map[string]bool, memo, visiting map[funcKey]bool) bool {
	if v, ok := memo[k]; ok {
		return v
	}
	if visiting[k] {
		return false
	}
	visiting[k] = true
	defer delete(visiting, k)
	n := g.funcs[k]
	ok := slices.ContainsFunc(n.queries, func(q string) bool { return want[q] })
	for _, c := range n.calls {
		if ok {
			break
		}
		ok = g.reaches(c, want, memo, visiting)
	}
	memo[k] = ok
	return ok
}

// covered reports whether k reaches a lock in want, or has callers and all
// of them are covered. It returns the entry points that are not.
func (g *callGraph) uncovered(k funcKey, want map[string]bool, memo, seen map[funcKey]bool) []funcKey {
	if seen[k] {
		return nil // a cycle adds no new entry point
	}
	seen[k] = true
	if g.reaches(k, want, memo, map[funcKey]bool{}) {
		return nil
	}
	callers := g.callers[k]
	if len(callers) == 0 {
		return []funcKey{k}
	}
	var out []funcKey
	for _, c := range callers {
		out = append(out, g.uncovered(c, want, memo, seen)...)
	}
	return out
}

// queryMarkers reads every query and its scope marker.
type queryMarkers struct {
	all      map[string]sqlQuery
	scoped   map[string]bool     // queries with a scope predicate
	lockedBy map[string][]string // query → locks named by its marker
}

func readQueryMarkers(t *testing.T) queryMarkers {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("queries", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no query files found: %v", err)
	}
	m := queryMarkers{all: map[string]sqlQuery{}, scoped: map[string]bool{}, lockedBy: map[string][]string{}}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range parseQueries(filepath.Base(f), string(src)) {
			m.all[q.name] = q
			if strings.Contains(q.body, scopeAllArg) || strings.Contains(q.body, portalScopeArg) {
				m.scoped[q.name] = true
			}
			if locks := lockedByNames(q.comments); locks != nil {
				m.lockedBy[q.name] = locks
			}
		}
	}
	return m
}

// TestLockedQueriesAreReachedOnlyAfterTheirLock is the call-graph half of
// the scope check.
func TestLockedQueriesAreReachedOnlyAfterTheirLock(t *testing.T) {
	t.Parallel()
	m := readQueryMarkers(t)
	if len(m.lockedBy) == 0 {
		t.Fatal("no locked-by markers found")
	}
	names := map[string]bool{}
	for n := range m.all {
		names[n] = true
	}
	g := buildCallGraph(t, filepath.Join("..", ".."), names)
	if len(g.funcs) < 500 {
		t.Fatalf("call graph has %d functions; the parser missed the sources", len(g.funcs))
	}

	used := map[string]bool{}
	for _, n := range g.funcs {
		for _, q := range n.queries {
			used[q] = true
		}
	}
	for _, q := range sortedKeys(m.lockedBy) {
		if !used[q] {
			t.Errorf("query %s is marked locked-by but no Go function calls it (the call graph may miss its caller)", q)
		}
	}
	for _, k := range sortedFuncs(g) {
		n := g.funcs[k]
		for _, q := range n.queries {
			locks, ok := m.lockedBy[q]
			if !ok {
				continue
			}
			want := map[string]bool{}
			for _, l := range locks {
				want[l] = true
			}
			if bad := g.uncovered(k, want, map[funcKey]bool{}, map[funcKey]bool{}); len(bad) > 0 {
				t.Errorf("%s (%s) calls %s, locked by %s, but these entry points reach none of them: %v",
					k, n.pos, q, strings.Join(locks, ", "), bad)
			}
		}
	}
}

// TestCallGraphFindsAMissingLock plants a service whose second method uses a
// locked query without the lock.
func TestCallGraphFindsAMissingLock(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir := filepath.Join(root, "internal", "planted")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	const src = `package planted

import (
	"context"

	"github.com/synt0x-lab/pentmax/internal/db/store"
)

type Service struct{ db store.DBTX }

func (s *Service) Good(ctx context.Context) error {
	q := store.New(s.db)
	if err := lock(ctx, q); err != nil {
		return err
	}
	return s.write(ctx, q)
}

func (s *Service) Bad(ctx context.Context) error {
	return s.inTx(ctx, func(q *store.Queries) error { return s.write(ctx, q) })
}

func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries) error) error { return nil }

func lock(ctx context.Context, q *store.Queries) error { return q.LockThing(ctx) }

func (s *Service) write(ctx context.Context, q *store.Queries) error { return q.WriteThing(ctx) }
`
	if err := os.WriteFile(filepath.Join(dir, "planted.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	g := buildCallGraph(t, root, map[string]bool{"LockThing": true, "WriteThing": true})
	want := map[string]bool{"LockThing": true}
	write := funcKey("internal/planted.Service.write")
	if n := g.funcs[write]; n == nil || !slices.Contains(n.queries, "WriteThing") {
		t.Fatalf("write = %+v", n)
	}
	bad := g.uncovered(write, want, map[funcKey]bool{}, map[funcKey]bool{})
	if !slices.Equal(bad, []funcKey{"internal/planted.Service.Bad"}) {
		t.Errorf("uncovered = %v, want only Bad", bad)
	}
}

// TestLockedQueriesSuggest prints, for every query marked locked-by, the
// scoped lock queries that all of its entry points reach. Run with
// PENTMAX_SCOPE_SUGGEST=1 when writing a new marker.
func TestLockedQueriesSuggest(t *testing.T) {
	if os.Getenv("PENTMAX_SCOPE_SUGGEST") == "" {
		t.Skip("set PENTMAX_SCOPE_SUGGEST=1")
	}
	m := readQueryMarkers(t)
	names := map[string]bool{}
	for n := range m.all {
		names[n] = true
	}
	g := buildCallGraph(t, filepath.Join("..", ".."), names)
	callersOf := map[string][]funcKey{}
	for k, n := range g.funcs {
		for _, q := range n.queries {
			callersOf[q] = append(callersOf[q], k)
		}
	}
	for _, q := range sortedKeys(m.all) {
		if !strings.Contains(m.all[q].comments, "scope:") || m.scoped[q] {
			continue
		}
		// The scoped queries each entry point reaches, then a greedy cover
		// that prefers engagement locks, other locks and checks, then reads.
		var reach []map[string]bool
		var roots []funcKey
		for _, k := range callersOf[q] {
			for _, root := range g.roots(k) {
				if slices.Contains(roots, root) {
					continue
				}
				roots = append(roots, root)
				got := map[string]bool{}
				g.collect(root, m.scoped, got, map[funcKey]bool{})
				reach = append(reach, got)
			}
		}
		rank := func(n string) int {
			switch {
			case n == "LockEngagementForChange", n == "LockEngagement", n == "PortalLockEngagement":
				return 0
			case strings.HasPrefix(strings.TrimPrefix(n, "Portal"), "Lock"):
				return 1
			case strings.HasPrefix(strings.TrimPrefix(n, "Portal"), "Check"):
				return 2
			default:
				return 3
			}
		}
		cands := map[string]bool{}
		for _, r := range reach {
			for n := range r {
				cands[n] = true
			}
		}
		order := sortedKeys(cands)
		slices.SortStableFunc(order, func(a, b string) int { return rank(a) - rank(b) })
		var chosen []string
		left := slices.Clone(roots)
		for _, c := range order {
			var rest []funcKey
			hit := false
			for i, r := range roots {
				if !slices.Contains(left, r) {
					continue
				}
				if reach[i][c] {
					hit = true
				} else {
					rest = append(rest, r)
				}
			}
			if hit {
				chosen = append(chosen, c)
				left = rest
			}
			if len(left) == 0 {
				break
			}
		}
		fmt.Printf("%s\t%s\t%s\tuncovered=%v\t%s\n", m.all[q].file, q, strings.Join(chosen, ", "), left,
			strings.Join(strings.Fields(strings.ReplaceAll(m.all[q].comments, "\n", " ")), " "))
	}
}

func (g *callGraph) roots(k funcKey) []funcKey {
	var out []funcKey
	seen := map[funcKey]bool{}
	var walk func(funcKey)
	walk = func(k funcKey) {
		if seen[k] {
			return
		}
		seen[k] = true
		if len(g.callers[k]) == 0 {
			out = append(out, k)
		}
		for _, c := range g.callers[k] {
			walk(c)
		}
	}
	walk(k)
	return out
}

func (g *callGraph) collect(k funcKey, scoped, out map[string]bool, seen map[funcKey]bool) {
	if seen[k] {
		return
	}
	seen[k] = true
	for _, q := range g.funcs[k].queries {
		if scoped[q] {
			out[q] = true
		}
	}
	for _, c := range g.funcs[k].calls {
		g.collect(c, scoped, out, seen)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedFuncs(g *callGraph) []funcKey {
	out := make([]funcKey, 0, len(g.funcs))
	for k := range g.funcs {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
