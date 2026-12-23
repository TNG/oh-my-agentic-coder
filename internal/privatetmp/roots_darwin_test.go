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

// stubGetconf makes roots ask a shell script instead of /usr/bin/getconf.
func stubGetconf(t *testing.T, script string) {
	t.Helper()
	stub := filepath.Join(t.TempDir(), "getconf")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	real := getconf
	getconf = stub
	t.Cleanup(func() { getconf = real })
}

// getconf follows an inherited SuffixEnv on some systems. The stub does so
// on all of them.
func TestRootsIgnoreInheritedSuffixWhereGetconfFollowsIt(t *testing.T) {
	stubGetconf(t, `echo "/users/$1${`+SuffixEnv+`:+/$`+SuffixEnv+`}/"`)
	t.Setenv(SuffixEnv, "elsewhere")

	tempRoot, cacheRoot, err := roots()
	if err != nil {
		t.Fatal(err)
	}

	if tempRoot != "/users/DARWIN_USER_TEMP_DIR" || cacheRoot != "/users/DARWIN_USER_CACHE_DIR" {
		t.Errorf("roots = %s and %s, want them without the inherited %s", tempRoot, cacheRoot, SuffixEnv)
	}
}

// Without an absolute path the session's folders would end up in the current
// directory.
func TestRootsRejectUnusableAnswers(t *testing.T) {
	for name, script := range map[string]string{
		"getconf fails":               `echo /users/T; exit 1`,
		"getconf fails for the cache": `[ "$1" = DARWIN_USER_TEMP_DIR ] && echo /users/T`,
		"empty answer":                `echo`,
		"relative path":               `echo users/T`,
		"relative path for the cache": `[ "$1" = DARWIN_USER_TEMP_DIR ] && echo /users/T || echo users/C`,
	} {
		t.Run(name, func(t *testing.T) {
			stubGetconf(t, script)

			tempRoot, cacheRoot, err := roots()

			if err == nil {
				t.Errorf("roots = %q and %q, want an error", tempRoot, cacheRoot)
			}
		})
	}
}
