package pathutil

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	// Same contract as testenv.ClearXDGBaseDirs, iterated directly because
	// testenv derives its list from this package and must not be imported
	// back. XDG_RUNTIME_DIR stays set: it holds per-session sockets, and
	// its short path keeps Unix socket paths under the kernel's length
	// limit.
	for _, name := range XDGBaseDirVars() {
		if name == "XDG_RUNTIME_DIR" {
			continue
		}
		os.Unsetenv(name)
	}
	os.Exit(m.Run())
}
