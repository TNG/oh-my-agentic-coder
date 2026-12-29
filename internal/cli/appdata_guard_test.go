package cli

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/TNG/oh-my-agentic-coder"

// TestDataArchitecture checks in the source what a test launch cannot show:
// what the data resolver may depend on, who may call it, and which sources
// the OpenCode session reader can reach. That a launch resolves once is
// TestLaunchDataOnce's job. Import aliases, dot imports, function values and
// functions and methods of the same package count as uses; a call x.M() counts
// as a use of every method M of the package. Not seen: what a function of
// another package does when the reader calls it, a value handed in from
// another package, and a name built at run time.
func TestDataArchitecture(t *testing.T) {
	root := filepath.Join("..", "..")

	t.Run("the resolver depends only on its input", func(t *testing.T) {
		allowedImports := []string{"crypto/sha256", "encoding/hex", "errors", "fmt", "path/filepath", "strings", modulePath + "/internal/config"}
		// The config package is allowed for the scope names only: it also
		// loads files and reads the environment.
		allowedConfig := []string{"DataScopeGlobal", "DataScopeWorkdir", "ValidateDataScope"}
		touchesFiles := []string{"Abs", "EvalSymlinks", "Glob", "Walk", "WalkDir"}
		pkg := parsePackage(t, filepath.Join(root, "internal", "appdata"))
		for _, f := range pkg.files {
			for _, imp := range f.imports {
				if !slices.Contains(allowedImports, imp) {
					t.Errorf("%s imports %s; the resolver may import only %v", f.name, imp, allowedImports)
				}
			}
		}
		for _, use := range pkg.uses(pkg.names()...) {
			if use.pkg == modulePath+"/internal/config" && !slices.Contains(allowedConfig, use.name) ||
				use.pkg == "path/filepath" && slices.Contains(touchesFiles, use.name) {
				t.Errorf("%s uses %s.%s; the resolver may not read files, the environment or configuration", use.at, use.pkg, use.name)
			}
		}
	})

	t.Run("only prepareData chooses the data source", func(t *testing.T) {
		resolve := ref{pkg: modulePath + "/internal/appdata", name: "Resolve"}
		// The sandbox's check resolves the source the launcher passed again
		// and only compares the result with it.
		callers := []string{"internal/cli.resolveData", "internal/sandboxrun.validateDataEnv"}
		for _, dir := range goPackageDirs(t, filepath.Join(root, "internal"), filepath.Join(root, "cmd")) {
			pkg := parsePackage(t, dir)
			for _, use := range pkg.uses(pkg.names()...) {
				if use.ref == resolve && !slices.Contains(callers, pkg.path+"."+use.in) {
					t.Errorf("%s in %s uses appdata.Resolve; choose the data source only in prepareData", use.at, use.in)
				}
				if pkg.path == "internal/cli" && use.ref == (ref{name: "resolveData"}) && use.in != "prepareData" {
					t.Errorf("%s in %s uses resolveData; choose the data source only in prepareData", use.at, use.in)
				}
			}
		}
	})

	t.Run("the OpenCode reader takes its source as arguments", func(t *testing.T) {
		readers := map[string][]string{
			"internal/session": {"ReadOpenCode"},
			"internal/cli":     {"selectOpenCodeSession", "confirmOpenCodeSession", "printOpenCodeHint", "runOpenCodeReader"},
		}
		// implicit lists, per package, what would let the reader find a
		// source of its own; nil stands for the whole package.
		implicit := map[string][]string{
			"os":                              {"Getenv", "LookupEnv", "Environ", "ExpandEnv", "Expand", "Getwd", "UserHomeDir", "UserConfigDir", "UserCacheDir", "StartProcess"},
			"syscall":                         {"Getenv", "Environ", "Exec", "ForkExec"},
			"os/exec":                         nil,
			modulePath + "/internal/appdata":  {"Resolve", "HostDataBase", "WorkdirDataDir"},
			modulePath + "/internal/config":   {"LoadLauncher", "DefaultLauncherConfig", "ValidateDataScope", "DataScopeGlobal", "DataScopeWorkdir"},
			modulePath + "/internal/pathutil": nil,
			modulePath + "/internal/session":  {"List", "KnownIDs"},
		}
		// exempt names the helpers of internal/cli the reader reaches that use
		// one of them for another purpose; nil names stand for the whole
		// package.
		exempt := map[string]struct {
			pkg   string
			names []string
		}{
			"runConfinedReader": {"os/exec", nil},                        // starts this binary
			"colorEnabled":      {"os", []string{"Getenv", "LookupEnv"}}, // reads NO_COLOR and TERM for the session picker
		}
		for dir, entries := range readers {
			pkg := parsePackage(t, filepath.Join(root, dir))
			for _, entry := range entries {
				if len(pkg.decls[entry]) == 0 {
					t.Errorf("reader entry %s.%s no longer exists; update the guard", dir, entry)
				}
			}
			if dir == "internal/cli" {
				for name := range exempt {
					if len(pkg.decls[name]) == 0 {
						t.Errorf("exempt helper %s.%s no longer exists; update the guard", dir, name)
					}
				}
			}
			for _, use := range pkg.uses(entries...) {
				names, listed := implicit[use.pkg]
				if !listed || names != nil && !slices.Contains(names, use.name) {
					continue
				}
				if ex, ok := exempt[use.in]; ok && dir == "internal/cli" && ex.pkg == use.pkg && (ex.names == nil || slices.Contains(ex.names, use.name)) {
					continue
				}
				t.Errorf("%s in %s uses %s; the OpenCode reader may read only the database and workdir it is given", use.at, use.in, use)
			}
			for _, lit := range pkg.stringLiterals(entries...) {
				if lit.value == "opencode" || strings.Contains(lit.value, "opencode.db") || strings.Contains(lit.value, "opencode/") || strings.Contains(lit.value, "/opencode") {
					t.Errorf("%s in %s names %q; the OpenCode reader may neither run OpenCode nor build a database path", lit.at, lit.in, lit.value)
				}
			}
		}
	})
}

// ref names a package-level object: pkg is the import path, "" for the
// package being checked.
type ref struct{ pkg, name string }

func (r ref) String() string {
	if r.pkg == "" {
		return r.name
	}
	return r.pkg + "." + r.name
}

// use is a reference to r at position at, inside the top-level declaration in.
type use struct {
	ref
	at, in string
}

type literal struct{ value, at, in string }

type goFile struct {
	name    string
	ast     *ast.File
	imports []string
	// importNames maps the name a file uses for an import to its path.
	importNames map[string]string
	dotImports  []string
}

// goPackage is the non-test source of one package, every platform's files
// together.
type goPackage struct {
	path  string // relative to the module root
	fset  *token.FileSet
	files []goFile
	// decls holds the top-level functions, variables and constants by name,
	// and methods as Type.Method.
	decls map[string][]declaration
	// methods maps a method name to its decls keys.
	methods map[string][]string
}

type declaration struct {
	file *goFile
	node ast.Node // *ast.FuncDecl or *ast.ValueSpec
}

func parsePackage(t *testing.T, dir string) *goPackage {
	t.Helper()
	rel, err := filepath.Rel(filepath.Join("..", ".."), dir)
	if err != nil {
		t.Fatal(err)
	}
	pkg := &goPackage{path: filepath.ToSlash(rel), fset: token.NewFileSet(), decls: map[string][]declaration{}, methods: map[string][]string{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		// Object resolution lets a local declaration shadow an import.
		file, err := parser.ParseFile(pkg.fset, filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			t.Fatalf("%s is not valid Go, so the architecture guard cannot check it: %v", filepath.Join(dir, e.Name()), err)
		}
		f := goFile{name: path.Join(pkg.path, e.Name()), ast: file, importNames: map[string]string{}}
		for _, imp := range file.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			f.imports = append(f.imports, p)
			name := path.Base(p)
			if imp.Name != nil {
				name = imp.Name.Name
			}
			if name == "." {
				f.dotImports = append(f.dotImports, p)
				continue
			}
			f.importNames[name] = p
		}
		pkg.files = append(pkg.files, f)
	}
	for i := range pkg.files {
		f := &pkg.files[i]
		for _, d := range f.ast.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				key := d.Name.Name
				if d.Recv != nil {
					key = receiverType(d.Recv.List[0].Type) + "." + d.Name.Name
					pkg.methods[d.Name.Name] = append(pkg.methods[d.Name.Name], key)
				}
				pkg.decls[key] = append(pkg.decls[key], declaration{f, d})
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if vs, ok := spec.(*ast.ValueSpec); ok {
						for _, n := range vs.Names {
							pkg.decls[n.Name] = append(pkg.decls[n.Name], declaration{f, vs})
						}
					}
				}
			}
		}
	}
	return pkg
}

// receiverType is the type name of a method receiver such as *T or T[K].
func receiverType(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverType(e.X)
	case *ast.IndexExpr:
		return receiverType(e.X)
	case *ast.IndexListExpr:
		return receiverType(e.X)
	case *ast.Ident:
		return e.Name
	}
	return "?"
}

func (p *goPackage) names() []string {
	var names []string
	for name := range p.decls {
		names = append(names, name)
	}
	return names
}

// uses lists the references made by the named declarations and by every
// declaration of the package they reach.
func (p *goPackage) uses(entries ...string) []use {
	var uses []use
	p.walk(entries, func(d declaration, in string, n ast.Node) {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && x.Obj == nil {
				if imp, ok := d.file.importNames[x.Name]; ok {
					uses = append(uses, use{ref{imp, n.Sel.Name}, p.position(n), in})
				}
			}
		case *ast.Ident:
			if p.isPackageLevel(n) {
				uses = append(uses, use{ref{"", n.Name}, p.position(n), in})
			}
			if n.Obj == nil && !p.isPackageLevel(n) {
				for _, imp := range d.file.dotImports {
					uses = append(uses, use{ref{imp, n.Name}, p.position(n), in})
				}
			}
		}
	})
	return uses
}

func (p *goPackage) stringLiterals(entries ...string) []literal {
	var lits []literal
	p.walk(entries, func(_ declaration, in string, n ast.Node) {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			value, _ := strconv.Unquote(lit.Value)
			lits = append(lits, literal{value, p.position(lit), in})
		}
	})
	return lits
}

// walk calls visit for every node of the named declarations and of the
// package's declarations they reach. A selector's field or method name and
// a composite literal's field key are not visited as identifiers; a selector
// x.M reaches every method M of the package, whatever the type of x, unless x
// names an imported package.
func (p *goPackage) walk(entries []string, visit func(d declaration, in string, n ast.Node)) {
	seen := map[string]bool{}
	queue := slices.Clone(entries)
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		for _, d := range p.decls[name] {
			var inspect func(ast.Node) bool
			inspect = func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if x, ok := n.X.(*ast.Ident); !ok || x.Obj != nil || d.file.importNames[x.Name] == "" {
						queue = append(queue, p.methods[n.Sel.Name]...)
					}
					visit(d, name, n)
					ast.Inspect(n.X, inspect)
					return false
				case *ast.KeyValueExpr:
					if _, isField := n.Key.(*ast.Ident); isField {
						ast.Inspect(n.Value, inspect)
						return false
					}
				case *ast.Ident:
					if p.isPackageLevel(n) {
						queue = append(queue, n.Name)
					}
				}
				if n != nil {
					visit(d, name, n)
				}
				return true
			}
			// The declared name itself is no use.
			switch n := d.node.(type) {
			case *ast.FuncDecl:
				ast.Inspect(n.Type, inspect)
				if n.Body != nil {
					ast.Inspect(n.Body, inspect)
				}
			case *ast.ValueSpec:
				if n.Type != nil {
					ast.Inspect(n.Type, inspect)
				}
				for _, v := range n.Values {
					ast.Inspect(v, inspect)
				}
			}
		}
	}
}

// isPackageLevel reports whether id refers to a top-level function,
// variable or constant of the package.
func (p *goPackage) isPackageLevel(id *ast.Ident) bool {
	decls, ok := p.decls[id.Name]
	if !ok {
		return false
	}
	if id.Obj == nil {
		return true
	}
	return slices.ContainsFunc(decls, func(d declaration) bool { return d.node == id.Obj.Decl })
}

func (p *goPackage) position(n ast.Node) string {
	pos := p.fset.Position(n.Pos())
	return path.Join(p.path, filepath.Base(pos.Filename)) + ":" + strconv.Itoa(pos.Line)
}

// goPackageDirs lists the folders below roots that hold Go source.
func goPackageDirs(t *testing.T, roots ...string) []string {
	t.Helper()
	var dirs []string
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) && p != root {
				return nil
			}
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(p, ".go") && !slices.Contains(dirs, filepath.Dir(p)) {
				dirs = append(dirs, filepath.Dir(p))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return dirs
}
