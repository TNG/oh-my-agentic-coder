//go:build darwin

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
)

// runSandboxFileServer is the confined child: it serves one guest
// connection on stdin and stdout.
//
//	omac sandbox fs-server --config <json>
func runSandboxFileServer(args []string, env *Env) int {
	fs := flag.NewFlagSet("fs-server", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	raw := fs.String("config", "", "exports and policy as JSON")
	if err := fs.Parse(args); err != nil {
		return ExitMisuse
	}
	var cfg microvm.FileServerConfig
	if err := json.Unmarshal([]byte(*raw), &cfg); err != nil {
		fmt.Fprintln(env.Stderr, "omac sandbox fs-server: --config:", err)
		return ExitMisuse
	}
	if err := microvm.ServeStdio(cfg); err != nil && err != io.EOF {
		fmt.Fprintln(env.Stderr, "omac sandbox fs-server:", err)
		return 1
	}
	return ExitOK
}

type exportFlags []fsserver.Export

func (e *exportFlags) String() string { return fmt.Sprint(*e) }

// Set parses name=/abs/path:rw or name=/abs/path:ro.
func (e *exportFlags) Set(v string) error {
	name, rest, ok := strings.Cut(v, "=")
	if !ok || name == "" {
		return fmt.Errorf("want name=/path:rw|ro, got %q", v)
	}
	path, mode := rest, "rw"
	if i := strings.LastIndex(rest, ":"); i > 0 {
		path, mode = rest[:i], rest[i+1:]
	}
	access := fsserver.ReadWrite
	switch mode {
	case "rw":
	case "ro":
		access = fsserver.ReadOnly
	default:
		return fmt.Errorf("access must be rw or ro, got %q", mode)
	}
	*e = append(*e, fsserver.Export{Name: name, HostPath: path, Access: access})
	return nil
}

// runSandboxFileListen serves exports to a guest on a Unix socket (vfkit
// maps a guest vsock port to it). Spike tool for tasks §1.3/§1.4.
//
//	omac sandbox fs-listen --socket <path> --export name=/path:rw [--profile <ref>] [--receive-fds]
//
// With --receive-fds, the socket takes connections from a local VM
// runner that passes each guest connection as a file descriptor, instead
// of guest connections relayed by vfkit.
func runSandboxFileListen(args []string, env *Env) int {
	fs := flag.NewFlagSet("fs-listen", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	socket := fs.String("socket", "", "Unix socket to listen on")
	profileRef := fs.String("profile", "", "sandbox profile (default: the default profile)")
	receiveFDs := fs.Bool("receive-fds", false, "accept guest connections as passed file descriptors")
	var exports exportFlags
	fs.Var(&exports, "export", "name=/abs/path:rw|ro (repeatable)")
	if err := fs.Parse(args); err != nil {
		return ExitMisuse
	}
	if *socket == "" || len(exports) == 0 {
		fmt.Fprintln(env.Stderr, "usage: omac sandbox fs-listen --socket <path> --export name=/path:rw|ro ... [--profile <ref>]")
		return ExitMisuse
	}
	fail := func(err error) int {
		fmt.Fprintln(env.Stderr, "omac sandbox fs-listen:", err)
		return 1
	}

	profile, _, err := sandboxprofile.Resolve(*profileRef)
	if err != nil {
		return fail(err)
	}
	grants, err := sandboxrun.ResolveGrants(profile, env.Workdir, io.Discard)
	if err != nil {
		return fail(err)
	}
	var roots []string
	for _, e := range exports {
		r, err := filepath.EvalSymlinks(e.HostPath)
		if err != nil {
			return fail(err)
		}
		roots = append(roots, r)
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	argv, policy, err := sandboxrun.FileServerConfinement(profile, grants, roots, []string{self, "sandbox", "fs-server"})
	if err != nil {
		return fail(err)
	}
	cfg, err := json.Marshal(microvm.FileServerConfig{Exports: exports, Policy: policy})
	if err != nil {
		return fail(err)
	}
	argv = append(argv, "--config", string(cfg))

	_ = os.Remove(*socket)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: *socket, Net: "unix"})
	if err != nil {
		return fail(err)
	}
	defer os.Remove(*socket)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(env.Stderr, "omac sandbox fs-listen: serving %d export(s) on %s\n", len(exports), *socket)
	serve := microvm.ServeUnix
	if *receiveFDs {
		serve = microvm.ServeFDs
	}
	if err := serve(ctx, ln, argv, roots[0], env.Stderr); err != nil {
		return fail(err)
	}
	return ExitOK
}
