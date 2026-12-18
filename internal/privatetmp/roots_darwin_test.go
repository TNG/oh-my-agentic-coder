//go:build darwin

package privatetmp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootsIgnoreInheritedSuffix(t *testing.T) {
	t.Setenv(SuffixEnv, "elsewhere")

	tempRoot, cacheRoot, err := roots()
	if err != nil {
		t.Fatal(err)
	}

	for want, root := range map[string]string{"T": tempRoot, "C": cacheRoot} {
		if filepath.Base(root) != want {
			t.Errorf("root %s is not named %s", root, want)
		}
		if strings.Contains(root, "elsewhere") {
			t.Errorf("root %s follows the inherited %s", root, SuffixEnv)
		}
		if info, err := os.Stat(root); err != nil || !info.IsDir() {
			t.Errorf("root %s is not an existing directory: %v", root, err)
		}
	}
	if filepath.Dir(tempRoot) != filepath.Dir(cacheRoot) {
		t.Errorf("roots %s and %s have different parents", tempRoot, cacheRoot)
	}
}

// Whether getconf follows an inherited SuffixEnv depends on the system: it
// does on GitHub's macOS runners and does not on a Mac with System Integrity
// Protection on. The stub follows it, so the test means the same everywhere.
func TestRootsIgnoreInheritedSuffixWhereGetconfFollowsIt(t *testing.T) {
	stub := filepath.Join(t.TempDir(), "getconf")
	script := "#!/bin/sh\n" +
		`echo "/users/$1${` + SuffixEnv + `:+/$` + SuffixEnv + `}/"` + "\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	real := getconf
	getconf = stub
	t.Cleanup(func() { getconf = real })
	t.Setenv(SuffixEnv, "elsewhere")

	tempRoot, cacheRoot, err := roots()
	if err != nil {
		t.Fatal(err)
	}

	if tempRoot != "/users/DARWIN_USER_TEMP_DIR" || cacheRoot != "/users/DARWIN_USER_CACHE_DIR" {
		t.Errorf("roots = %s and %s, want them without the inherited %s", tempRoot, cacheRoot, SuffixEnv)
	}
}
