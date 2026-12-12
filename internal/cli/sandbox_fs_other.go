//go:build !darwin

package cli

import "fmt"

func runSandboxFileServer(_ []string, env *Env) int {
	fmt.Fprintln(env.Stderr, "omac sandbox fs-server: macOS only")
	return ExitMisuse
}

func runSandboxFileListen(_ []string, env *Env) int {
	fmt.Fprintln(env.Stderr, "omac sandbox fs-listen: macOS only")
	return ExitMisuse
}
