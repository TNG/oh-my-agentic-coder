//go:build !linux

package cli

import "fmt"

func runGuest(_ []string, env *Env) int {
	fmt.Fprintln(env.Stderr, "omac guest: only runs inside the microVM guest (Linux)")
	return ExitMisuse
}
