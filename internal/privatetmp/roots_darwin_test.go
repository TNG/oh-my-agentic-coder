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
