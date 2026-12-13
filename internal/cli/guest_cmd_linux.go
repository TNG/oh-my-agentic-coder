//go:build linux

package cli

import (
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/guest"
)

// runGuest is the microVM guest side, run from the guest's initramfs:
//
//	omac guest init    PID 1: mounts the root disk, starts the agent, reaps orphans
//	omac guest agent   serves the session with the host and runs the harness
//	omac guest connect <host> <port>
//	                   tunnels stdin and stdout to host:port through omac's
//	                   proxy (SSH's ProxyCommand inside the VM)
func runGuest(args []string, env *Env) int {
	if len(args) == 3 && args[0] == "connect" {
		return runGuestConnect(args[1], args[2], env)
	}
	if len(args) != 1 {
		fmt.Fprintln(env.Stderr, "usage: omac guest init|agent|connect <host> <port>")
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

func runGuestConnect(host, portArg string, env *Env) int {
	port, err := strconv.Atoi(portArg)
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintf(env.Stderr, "omac guest connect: invalid port %q\n", portArg)
		return ExitMisuse
	}
	proxy := guest.ProxyURLFromEnv(os.Getenv)
	if proxy == "" {
		fmt.Fprintln(env.Stderr, "omac guest connect: no proxy in the environment (HTTPS_PROXY)")
		return 1
	}
	if err := guest.Connect(proxy, host, port, os.Stdin, os.Stdout, net.Dial); err != nil {
		fmt.Fprintln(env.Stderr, "omac guest connect:", err)
		return 1
	}
	return ExitOK
}
