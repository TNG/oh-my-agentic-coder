package cli

import (
	"os"
	"path/filepath"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// injectHostProtectedPaths keeps each baseline protected path at its host
// location when the launch env (extra) changes a variable the entry names.
// `omac sandbox run` expands "$VAR/..." entries in its own environment,
// which carries extra: the OpenCode v2 pin's XDG_STATE_HOME would move
// "$XDG_STATE_HOME/omac" into the per-launch tmp and leave the host state
// dir, which holds the audit trail and the sandbox log, unprotected. The
// host spelling is passed as --deny-literal because it is already
// expanded. A variable unset on the host is skipped: the entry's "~/..."
// twin covers the default location.
func injectHostProtectedPaths(argv []string, extra map[string]string, plan sandboxPlan) []string {
	if !plan.Native {
		return argv
	}
	var overrideDeny []string
	if plan.Policy != nil {
		overrideDeny = plan.Policy.Filesystem.OverrideDeny
	}
	for _, entry := range sandboxprofile.PlatformBaseline().ProtectedPaths {
		if !namesRedirectedVar(entry, extra) {
			continue
		}
		one := sandboxprofile.Baseline{ProtectedPaths: []string{entry}}
		for _, host := range sandboxprofile.EffectiveProtectedPaths(one, overrideDeny) {
			if filepath.IsAbs(host) {
				argv = injectSandboxFlag(argv, "--deny-literal", host)
			}
		}
	}
	return argv
}

// namesRedirectedVar reports whether entry names a variable that is set on
// the host and that extra sets to a different value.
func namesRedirectedVar(entry string, extra map[string]string) bool {
	redirected := false
	os.Expand(entry, func(name string) string {
		host := os.Getenv(name)
		if v, ok := extra[name]; ok && host != "" && v != host {
			redirected = true
		}
		return ""
	})
	return redirected
}
