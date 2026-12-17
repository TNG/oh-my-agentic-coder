//go:build darwin

package privatetmp

import (
	"fmt"
	"os/exec"
	"path/filepath"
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
// directories the system itself reports. getconf ships with macOS and
// therefore ignores an inherited SuffixEnv.
func roots() (tempRoot, cacheRoot string, err error) {
	if tempRoot, err = userDir("DARWIN_USER_TEMP_DIR"); err != nil {
		return "", "", err
	}
	if cacheRoot, err = userDir("DARWIN_USER_CACHE_DIR"); err != nil {
		return "", "", err
	}
	return tempRoot, cacheRoot, nil
}

func userDir(name string) (string, error) {
	out, err := exec.Command("/usr/bin/getconf", name).Output()
	if err != nil {
		return "", fmt.Errorf("getconf %s: %w", name, err)
	}
	dir := strings.TrimRight(strings.TrimSpace(string(out)), "/")
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("getconf %s returned %q, want an absolute path", name, dir)
	}
	return dir, nil
}
