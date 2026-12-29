package testenv

import (
	"os"
	"testing"
)

// ShortTmpDir creates a folder directly under /tmp, removed when the test
// ends, and returns its path. Launch tests need such a folder: /tmp lies
// outside the write grants of every sandbox baseline, and a Unix socket
// path below it stays under the kernel's length limit (104 bytes on macOS).
// Where /tmp is not writable, as inside some sandboxes, the test is skipped
// locally and fails in CI (see SkipOrFailCI).
func ShortTmpDir(tb testing.TB, prefix string) string {
	tb.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		SkipOrFailCI(tb, "cannot create a folder in /tmp (%v): this test needs a short path outside the sandbox baselines", err)
	}
	tb.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// RequireWritableTmp is ShortTmpDir for a test that creates its folder under
// /tmp itself, at a path it chooses.
func RequireWritableTmp(tb testing.TB) {
	tb.Helper()
	ShortTmpDir(tb, "omac-probe-")
}

// GitEnv returns environment entries that keep git away from the git config
// of the user and the system. A test that runs git adds them, so a setting
// on the developer's machine, or a config file the test cannot read, does
// not change what git does.
func GitEnv() []string {
	return []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1"}
}
