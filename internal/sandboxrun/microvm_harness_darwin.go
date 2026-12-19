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

var versionPattern = regexp.MustCompile(`(?:^|[^0-9A-Za-z.])v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)`)

// parseVersion returns the first version number in a --version output:
// "2.1.197 (Claude Code)", "codex-cli 0.142.5", "opencode v2.4.1".
func parseVersion(out string) string {
	if m := versionPattern.FindStringSubmatch(out); m != nil {
		return strings.TrimRight(m[1], ".")
	}
	return ""
}

// hostVersion runs `<program> --version` on the Mac. It returns "" and
// why when the output holds no version.
func hostVersion(program string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "--version")
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if v := parseVersion(string(out)); v != "" {
		return v, nil
	}
	if err == nil {
		err = fmt.Errorf("no version in its output %q", strings.TrimSpace(string(out)))
	} else if len(out) > 0 {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return "", err
}

// guestHarness is what the guest installs for the inner command: the
// harness's npm package at the Mac's version, and its guest-only paths.
// It returns nil for an inner command that is not a harness.
func guestHarness(innerArgv []string, home string, version func(string) (string, error), warn io.Writer) (*protocol.Harness, error) {
	name := harnessName(innerArgv)
	if name == "" {
		return nil, nil
	}
	h, _ := config.LookupHarness(name)
	if h.LinuxInstall == nil {
		return nil, fmt.Errorf("%s cannot run in the microvm runtime yet: it has no Linux install recipe", h.Name)
	}
	v, verr := version(innerArgv[0])
	spec := h.LinuxInstall.NPMPackage(v)
	if v != "" {
		spec += "@" + v
	} else {
		fmt.Fprintf(warn, "omac sandbox: microvm: could not tell the version of %s on this Mac (%v); the VM gets the latest %s\n", innerArgv[0], verr, spec)
	}
	g := &protocol.Harness{Name: h.Name, Package: spec, Command: filepath.Base(innerArgv[0])}
	expand := func(p string) string {
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			return filepath.Join(home, rest)
		}
		return p
	}
	for _, p := range h.LinuxInstall.GuestOnlyPaths {
		g.GuestOnly = append(g.GuestOnly, expand(p))
	}
	for _, d := range h.LinuxInstall.GuestOnlyDirs {
		g.GuestOnlyDirs = append(g.GuestOnlyDirs, protocol.GuestOnlyDir{Path: expand(d.Path), Shared: d.Shared})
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
