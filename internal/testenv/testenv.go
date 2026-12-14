// Package testenv prepares the process environment of a test binary and
// probes capabilities that differ between hosts.
package testenv

import (
	"os"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// ClearXDGBaseDirs unsets the XDG variables that redirect omac's persistent
// files, so a test that isolates only HOME cannot reach the config, state or
// cache of the developer who runs it. Call it from TestMain; a test that
// needs one of the variables sets it itself.
//
// XDG_RUNTIME_DIR stays: it holds only per-session sockets, and its short
// path keeps Unix socket paths under the kernel's length limit.
func ClearXDGBaseDirs() {
	for _, name := range pathutil.XDGBaseDirVars() {
		if name == "XDG_RUNTIME_DIR" {
			continue
		}
		os.Unsetenv(name)
	}
}
