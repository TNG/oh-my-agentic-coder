package sandboxrun

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

//go:embed shims/mktemp
var mktempShim []byte

// systemMktemp is the program the wrapper stands in for.
const systemMktemp = "/usr/bin/mktemp"

// setupMktempShim makes a plain `mktemp` work in a macOS session, where the
// system's mktemp ignores TMPDIR and targets the closed per-user temp
// directory. The wrapper gets a folder of its own beside the private temp
// directory: inside it, the session could rewrite or delete the wrapper.
//
// A caller that names /usr/bin/mktemp, or a login shell (which puts
// /usr/bin first on PATH), bypasses the wrapper. A session whose PATH finds
// another mktemp first gets no wrapper: GNU mktemp follows TMPDIR by itself
// and has options the system's lacks.
func setupMktempShim(goos string, f *sandboxprofile.Flags, grants *Grants, injected map[string]string, getenv func(string) string) (cleanup func(), err error) {
	noop := func() {}
	if goos != "darwin" || f.PrivateTmp == "" {
		return noop, nil
	}
	path := injected["PATH"]
	if path == "" {
		path = getenv("PATH")
	}
	// An unset PATH makes shells fall back to their built-in default;
	// setting it to the wrapper folder alone would replace that default.
	if path == "" {
		return noop, nil
	}
	if first := firstOnPath(path, "mktemp"); first != "" && !sameFile(first, systemMktemp) {
		return noop, nil
	}

	dir, err := os.MkdirTemp(filepath.Dir(f.PrivateTmp), "omac-shims-")
	if err != nil {
		return noop, fmt.Errorf("mktemp wrapper: %w", err)
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	if err := os.WriteFile(filepath.Join(dir, "mktemp"), mktempShim, 0o555); err != nil {
		cleanup()
		return noop, fmt.Errorf("mktemp wrapper: %w", err)
	}
	grants.ReadPaths = append(grants.ReadPaths, dir)
	injected["PATH"] = dir + string(filepath.ListSeparator) + path
	return cleanup, nil
}

// firstOnPath returns the first executable file called name in the folders
// of path, or "" when there is none.
func firstOnPath(path, name string) string {
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return candidate
		}
	}
	return ""
}
