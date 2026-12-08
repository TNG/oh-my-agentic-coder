package config

import (
	"fmt"
	"os"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

// TestMain gives the whole test binary an empty home and clears every harness
// config-home override (CLAUDE_CONFIG_DIR and friends). A test that fakes only
// its workdir would otherwise read the developer's real config, and an ambient
// override names an absolute path that would win over a faked $HOME.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "omac-config-test-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "config tests: temp home:", err)
		os.Exit(1)
	}
	os.Setenv("HOME", home)
	testenv.ClearXDGBaseDirs()
	for _, name := range HomeEnvNames() {
		os.Unsetenv(name)
	}
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}
