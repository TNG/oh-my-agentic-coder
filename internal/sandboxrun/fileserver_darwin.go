//go:build darwin

package sandboxrun

import (
	"path/filepath"
	"slices"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// FileServerConfinement returns the argv that runs innerArgv (a microVM
// file server) under the Seatbelt profile the builtin runtime would
// generate for g, and the policy the server itself applies.
//
// The profile differs from a harness launch in three ways: the server
// gets no network at all (it speaks only on inherited descriptors);
// every export root is also covered by the name rules, so a protected
// file created on the host after launch is hidden too; and write-only
// grants are readable, because the server must open their folders to
// walk them. For those the server's own check is the only layer keeping
// contents from the guest (fsserver.WriteOnly).
func FileServerConfinement(p *sandboxprofile.Profile, g *Grants, exportRoots, innerArgv []string) ([]string, fsserver.Policy, error) {
	base := sandboxprofile.PlatformBaseline()
	globs := denyGlobs(p.Filesystem.Deny, base.WorkdirProtected, p.Filesystem.OverrideDeny)

	gz := *g
	gz.NetworkMode = sandboxprofile.ModeBlocked
	gz.ProxyPort = 0
	gz.ListenPorts, gz.AllowTCPConnect, gz.OpenPorts = nil, nil, nil
	gz.UnixSockets, gz.UnixSocketDirs = nil, nil
	gz.AllowPaths = append(slices.Clone(g.AllowPaths), g.WritePaths...)
	gz.WritePaths = nil
	gz.NameDenyGlobs = globs
	gz.NameDenyRoots = append([]string{}, g.NameDenyRoots...)
	for _, root := range exportRoots {
		if ok, _ := canDenyByName(root, globs, p.Filesystem.OverrideDeny); ok {
			gz.NameDenyRoots = append(gz.NameDenyRoots, root)
		}
	}
	gz.NameDenyRoots = dedupe(gz.NameDenyRoots)

	argv, err := BuildChildArgv(&gz, innerArgv)
	if err != nil {
		return nil, fsserver.Policy{}, err
	}

	var lifted []string
	for _, o := range p.Filesystem.OverrideDeny {
		if exp, err := sandboxprofile.ExpandPath(o); err == nil && filepath.IsAbs(exp) {
			lifted = append(lifted, exp)
		}
	}
	return argv, fsserver.Policy{
		Protected: g.ProtectedPaths,
		NameGlobs: globs,
		Lifted:    lifted,
	}, nil
}
