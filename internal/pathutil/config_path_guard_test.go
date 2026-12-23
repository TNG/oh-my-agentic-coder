package pathutil

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestOnlyPathutilBuildsTheConfigFolderPath fails when code outside this
// package builds the omac config folder path itself: by joining ".config" and
// "omac", by appending "/.config/omac" to a home directory, or by joining
// $XDG_CONFIG_HOME with "omac". Such code skips ConfigDir's rules and can
// split one setup across two folders (issue #369). Comments and message
// texts are not checked.
func TestOnlyPathutilBuildsTheConfigFolderPath(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	for _, tree := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, tree), func(path string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) && path != filepath.Join(repoRoot, tree) {
				return nil
			}
			if err != nil {
				return err
			}
			if d.IsDir() {
				if filepath.Base(path) == "pathutil" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if buildsConfigFolderPath(n) {
					t.Errorf("%s builds the omac config folder path itself; use pathutil.ConfigDir", fset.Position(n.Pos()))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func buildsConfigFolderPath(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.CallExpr:
		for i := 0; i+1 < len(n.Args); i++ {
			next := stringLiteral(n.Args[i+1])
			if next != "omac" {
				continue
			}
			if stringLiteral(n.Args[i]) == ".config" || readsEnv(n.Args[i], "XDG_CONFIG_HOME") {
				return true
			}
		}
	case *ast.BinaryExpr:
		return n.Op == token.ADD && strings.HasPrefix(stringLiteral(n.Y), "/.config/omac")
	}
	return false
}

// readsEnv reports whether e is a call such as os.Getenv(name).
func readsEnv(e ast.Expr, name string) bool {
	call, ok := e.(*ast.CallExpr)
	return ok && len(call.Args) == 1 && stringLiteral(call.Args[0]) == name
}

func stringLiteral(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	return s
}
