package testbuild

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var skippedDirs = map[string]bool{
	"node_modules": true,
	"website":      true,
}

// ignoredByGoTool reports whether the go tool skips a directory of this
// name, so no test in it ever runs: ".git", ".agents", "_old".
func ignoredByGoTool(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

func TestNoDirectGoBuildInTests(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("%s is not the module root: %v", root, err)
	}
	ownDir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path != root {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && ignoredByGoTool(d.Name()) || skippedDirs[d.Name()] || path == ownDir {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		lines, err := directGoBuildLines(path, nil)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, line := range lines {
			t.Errorf("%s:%d runs go build or go install directly; use testbuild.Binary or testbuild.Omac", rel, line)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDirectGoBuildLinesFindsCalls(t *testing.T) {
	src := `package x

import "os/exec"

// exec.Command("go", "build") in a comment is fine.
/*
exec.Command("go", "build") in a block comment is fine too.
*/
func f() {
	exec.Command("go", "build", "-o", bin, "./cmd/omac")
	exec.CommandContext(ctx, "/usr/local/go/bin/go", "install", "./cmd/omac")
	exec.CommandContext(t.Context(), "go", "build", "./cmd/omac")
	exec.CommandContext(context.Background(), "go", "install", ".")
	exec.CommandContext(context.WithValue(ctx, "key", value), "go", "build", ".")
	exec.Command(
		"go", "install", ".",
	)
	exec.Command("go", "run", ".")
	exec.Command("cargo", "build")
}
`
	got, err := directGoBuildLines("probe.go", src)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{10, 11, 12, 13, 14, 15}
	if !slices.Equal(got, want) {
		t.Errorf("directGoBuildLines = %v, want %v", got, want)
	}
}

func TestDirectGoBuildLinesResolvesExecImports(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
		want []int
	}{
		{"alias and shadow", `package x
import runner "os/exec"
func f() { runner.Command("go", "build", ".") }
func g() {
	runner := struct{ Command func(...string) }{}
	runner.Command("go", "build", ".")
}
`, []int{3}},
		{"dot import and shadow", `package x
import . "os/exec"
func f() { Command("go", "install", ".") }
func g() {
	Command := func(...string) {}
	Command("go", "build", ".")
}
`, []int{3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := directGoBuildLines("probe.go", tc.src)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("directGoBuildLines = %v, want %v", got, tc.want)
			}
		})
	}
}

func directGoBuildLines(filename string, src any) ([]int, error) {
	fset := token.NewFileSet()
	// Resolve local declarations so they can shadow os/exec imports.
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, err
	}
	execNames := map[string]bool{}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if path == "os/exec" {
			name := "exec"
			if imp.Name != nil {
				name = imp.Name.Name
			}
			execNames[name] = true
		}
	}
	var lines []int
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		program := 0
		switch execCommandName(call.Fun, execNames) {
		case "Command":
		case "CommandContext":
			program = 1
		default:
			return true
		}
		if len(call.Args) > program+1 && filepath.Base(stringLiteral(call.Args[program])) == "go" {
			switch stringLiteral(call.Args[program+1]) {
			case "build", "install":
				lines = append(lines, fset.PositionFor(call.Pos(), false).Line)
			}
		}
		return true
	})
	return lines, nil
}

func execCommandName(expr ast.Expr, execNames map[string]bool) string {
	var ref *ast.Ident
	var command string
	switch fun := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		if pkg, ok := fun.X.(*ast.Ident); ok && execNames[pkg.Name] {
			ref, command = pkg, fun.Sel.Name
		}
	case *ast.Ident:
		if execNames["."] {
			ref, command = fun, fun.Name
		}
	}
	if ref != nil && ref.Obj == nil {
		return command
	}
	return ""
}

func stringLiteral(expr ast.Expr) string {
	lit, ok := ast.Unparen(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	value, _ := strconv.Unquote(lit.Value)
	return value
}
