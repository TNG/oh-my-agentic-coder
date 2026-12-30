//go:build darwin

package privatetmp

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

func create() (Dirs, error) {
	tempRoot, cacheRoot, err := roots()
	if err != nil {
		return Dirs{}, err
	}
	return CreateIn(tempRoot, cacheRoot)
}

// roots asks the system for the user's temp and cache directory. $TMPDIR is
// no substitute: it may point anywhere, and SuffixEnv works only below the
// directories the system itself reports.
func roots() (tempRoot, cacheRoot string, err error) {
	if tempRoot, err = userDir("DARWIN_USER_TEMP_DIR"); err != nil {
		return "", "", err
	}
	if cacheRoot, err = userDir("DARWIN_USER_CACHE_DIR"); err != nil {
		return "", "", err
	}
	return tempRoot, cacheRoot, nil
}

// getconf is replaced in tests.
var getconf = "/usr/bin/getconf"

// userDir asks without an inherited SuffixEnv. Whether getconf follows that
// variable depends on the system, and where it does, the answer would be a
// folder inside the directory.
func userDir(name string) (string, error) {
	cmd := exec.Command(getconf, name)
	cmd.Env = slices.DeleteFunc(os.Environ(), func(variable string) bool {
		return strings.HasPrefix(variable, SuffixEnv+"=")
	})
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("getconf %s: %w", name, err)
	}
	dir := strings.TrimRight(strings.TrimSpace(string(out)), "/")
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("getconf %s returned %q, want an absolute path", name, dir)
	}
	return dir, nil
}
