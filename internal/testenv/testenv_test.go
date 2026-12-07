package testenv

import (
	"os"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// ClearXDGBaseDirs keeps every persistent XDG variable omac reads hermetic
// inside an omac sandbox, which exports them into the test process, while
// XDG_RUNTIME_DIR stays (per-session sockets, short socket paths). Deriving
// the names from pathutil makes this test fail when omac starts reading a
// new variable the clear list forgot.
func TestClearXDGBaseDirs(t *testing.T) {
	for _, name := range pathutil.XDGBaseDirVars() {
		t.Setenv(name, "/omac-testenv-value")
	}
	t.Setenv("XDG_RUNTIME_DIR", "/omac-testenv-runtime")

	ClearXDGBaseDirs()

	for _, name := range pathutil.XDGBaseDirVars() {
		if name == "XDG_RUNTIME_DIR" {
			continue
		}
		if _, ok := os.LookupEnv(name); ok {
			t.Errorf("%s is still set after ClearXDGBaseDirs", name)
		}
	}
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		t.Error("XDG_RUNTIME_DIR must stay set: its short path keeps Unix socket paths under the kernel's length limit")
	}
}
