package testbuild

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var directGoBuild = regexp.MustCompile(`exec\.Command(Context)?\([^"\n]*"[^"]*\bgo",\s*"(build|install)"`)

var skippedDirs = map[string]bool{
	".git":         true,
	".worktrees":   true,
	"node_modules": true,
	"website":      true,
}

// TestNoDirectGoBuildInTests keeps every test build on Binary or Omac. The
// files are read as text, so files behind build tags such as linux or e2e
// are checked on every OS.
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
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skippedDirs[d.Name()] || path == ownDir {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, line := range directGoBuildLines(string(src)) {
			t.Errorf("%s:%d runs go build directly; use testbuild.Binary or testbuild.Omac", rel, line)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDirectGoBuildLinesFindsCalls(t *testing.T) {
	src := `package x

// exec.Command("go", "build") in a comment is fine.
func f() {
	exec.Command("go", "build", "-o", bin, "./cmd/omac")
	exec.CommandContext(ctx, "/usr/local/go/bin/go", "install", "./cmd/omac")
	exec.CommandContext(t.Context(), "go", "build", "./cmd/omac")
	exec.CommandContext(context.Background(), "go", "install", ".")
	exec.Command("go", "run", ".")
	exec.Command("cargo", "build")
}
`
	got := directGoBuildLines(src)
	want := []int{5, 6, 7, 8}
	if !slices.Equal(got, want) {
		t.Errorf("directGoBuildLines = %v, want %v", got, want)
	}
}

// directGoBuildLines returns the 1-based numbers of non-comment lines that
// start go build or go install through os/exec.
func directGoBuildLines(src string) []int {
	var lines []int
	for i, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		if directGoBuild.MatchString(line) {
			lines = append(lines, i+1)
		}
	}
	return lines
}
