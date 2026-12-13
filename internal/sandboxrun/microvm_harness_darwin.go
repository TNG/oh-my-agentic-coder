//go:build darwin

package sandboxrun

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
)

var versionPattern = regexp.MustCompile(`\b\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?\b`)

// parseVersion returns the first version number in a --version output:
// "2.1.197 (Claude Code)", "codex-cli 0.142.5".
func parseVersion(out string) string { return versionPattern.FindString(out) }

// hostVersion runs `<program> --version` on the Mac.
func hostVersion(program string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, "--version").Output()
	if err != nil {
		return ""
	}
	return parseVersion(string(out))
}

// guestHarness is what the guest installs for the inner command: the
// harness's npm package at the Mac's version, and its guest-only paths.
// It returns nil for an inner command that is not a harness.
func guestHarness(innerArgv []string, home string, version func(string) string, warn io.Writer) (*protocol.Harness, error) {
	name := harnessName(innerArgv)
	if name == "" {
		return nil, nil
	}
	h, _ := config.LookupHarness(name)
	if h.LinuxInstall == nil {
		return nil, fmt.Errorf("%s cannot run in the microvm runtime yet: it has no Linux install recipe", h.Name)
	}
	v := version(innerArgv[0])
	spec := h.LinuxInstall.NPMPackage(v)
	if v != "" {
		spec += "@" + v
	} else {
		fmt.Fprintf(warn, "omac sandbox: microvm: could not tell the version of %s on this Mac; the VM gets the latest %s\n", innerArgv[0], spec)
	}
	g := &protocol.Harness{Name: h.Name, Package: spec, Command: filepath.Base(innerArgv[0])}
	for _, p := range h.LinuxInstall.GuestOnlyPaths {
		g.GuestOnly = append(g.GuestOnly, filepath.Join(home, strings.TrimPrefix(p, "~/")))
	}
	return g, nil
}

// placeholderCleanup removes, after the session, the empty files the
// guest created on the Mac as mount points for guest-only paths that did
// not exist before.
func placeholderCleanup(paths []string) func() {
	var absent []string
	for _, p := range paths {
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			absent = append(absent, p)
		}
	}
	return func() {
		for _, p := range absent {
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && fi.Size() == 0 {
				os.Remove(p)
			}
		}
	}
}
