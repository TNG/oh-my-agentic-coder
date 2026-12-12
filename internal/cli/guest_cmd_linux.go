//go:build linux

package cli

import (
	"fmt"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/guest"
)

// runGuest is the microVM guest side, run from the guest's initramfs:
//
//	omac guest init    PID 1: mounts the root disk, starts the agent, reaps orphans
//	omac guest agent   serves the session with the host and runs the harness
func runGuest(args []string, env *Env) int {
	if len(args) != 1 {
		fmt.Fprintln(env.Stderr, "usage: omac guest init|agent")
		return ExitMisuse
	}
	switch args[0] {
	case "init":
		guest.Init()
		return ExitOK
	case "agent":
		code, err := guest.RunAgent()
		if err != nil {
			fmt.Fprintln(env.Stderr, "omac guest:", err)
		}
		return code
	default:
		fmt.Fprintf(env.Stderr, "omac guest: unknown verb %q\n", args[0])
		return ExitMisuse
	}
}
