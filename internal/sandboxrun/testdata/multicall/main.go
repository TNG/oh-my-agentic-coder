// multicall is a stand-in for multi-call binaries such as NixOS's
// coreutils or busybox: one binary, many names, dispatched on argv[0].
// The integration tests symlink it as "harness" and expect success only
// under that name.
package main

import (
	"os"
	"path/filepath"
)

func main() {
	// Missing the marker argument is a wrong invocation too — and a
	// panic would exit 2, muddying the tests' exit-code assertions.
	if filepath.Base(os.Args[0]) != "harness" || len(os.Args) < 2 {
		os.Exit(9)
	}
	if err := os.WriteFile(os.Args[1], []byte("dispatched\n"), 0o644); err != nil {
		os.Exit(7)
	}
}
