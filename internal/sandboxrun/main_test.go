package sandboxrun

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

func TestMain(m *testing.M) {
	testenv.ClearXDGBaseDirs()
	os.Exit(runWithTestPrivateTempRoots(m))
}

// runWithTestPrivateTempRoots lets Run create its private temp and cache
// directory below a per-run folder on macOS: inside an omac session the
// user's own temp and cache directory are closed.
func runWithTestPrivateTempRoots(m *testing.M) int {
	if runtime.GOOS != "darwin" {
		return m.Run()
	}
	parent, err := os.MkdirTemp("", "omac-t-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(parent)
	tempRoot, cacheRoot := filepath.Join(parent, "T"), filepath.Join(parent, "C")
	for _, root := range []string{tempRoot, cacheRoot} {
		if err := os.Mkdir(root, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	createPrivateTemp = func() (privatetmp.Dirs, error) { return privatetmp.CreateIn(tempRoot, cacheRoot) }
	return m.Run()
}
