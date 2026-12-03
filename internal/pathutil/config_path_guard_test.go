package pathutil

import (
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
// package joins ".config" and "omac" into a path itself. Such code ignores
// XDG_CONFIG_HOME and splits one setup across two folders (issue #369); it
// must call ConfigDir instead. Comments and message texts are not checked.
func TestOnlyPathutilBuildsTheConfigFolderPath(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	for _, tree := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, tree), func(path string, d fs.DirEntry, err error) error {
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
				call, ok := n.(*ast.CallExpr)
				if ok && hasAdjacentStringArgs(call, ".config", "omac") {
					t.Errorf("%s builds the omac config folder path itself; use pathutil.ConfigDir", fset.Position(call.Pos()))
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

func hasAdjacentStringArgs(call *ast.CallExpr, first, second string) bool {
	for i := 0; i+1 < len(call.Args); i++ {
		if stringLiteral(call.Args[i]) == first && stringLiteral(call.Args[i+1]) == second {
			return true
		}
	}
	return false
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
