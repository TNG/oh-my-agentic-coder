// Package testenv prepares the process environment of a test binary and
// probes capabilities that differ between hosts.
package testenv

import "os"

// ClearXDGBaseDirs unsets the XDG variables that redirect omac's persistent
// files, so a test that isolates only HOME cannot reach the config, state or
// cache of the developer who runs it. Call it from TestMain; a test that
// needs one of the variables sets it itself.
//
// XDG_RUNTIME_DIR stays: it holds only per-session sockets, and its short
// path keeps Unix socket paths under the kernel's length limit.
func ClearXDGBaseDirs() {
	for _, name := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"} {
		os.Unsetenv(name)
	}
}
