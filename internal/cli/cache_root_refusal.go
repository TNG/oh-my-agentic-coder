package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// refuseCacheRootInsideWritableGrants stops a launch when omac's persistent
// tool-cache root resolves inside a directory the sandbox gets read-write.
// The broad grant would hand the confined agent the whole cache root, so a
// session could plant artifacts — a package tree with an install script,
// compiler objects — that another project's session under a different
// profile later builds or runs, with no approval step in between. Only
// per-scope leaves are meant to be writable; the root itself must stay
// outside every writable grant.
//
// skip covers the launches that run no sandbox able to reach the cache:
// --no-sandbox, and for serve also --no-inner. --ephemeral-cache is no
// skip: it moves only this session's own cache scope into the per-launch
// tmp while the sandbox keeps every grant, so the persistent root stays
// agent-writable and must keep being refused.
//
// The checked set mirrors what sandboxrun.ResolveGrants grants the harness
// for this launch: the policy's write/allow/unix-dir grants, the platform
// baseline's write paths (which every launch gets, resolved policy or
// not), the workdir when its access mode grants write, and the per-launch
// scratch directories. With a nil policy (an external launcher, or resolution
// failed) the profile's own grants are unknown, so the workdir, the
// baseline writes and the scratch directories are checked; a launcher that applies no
// omac baseline can be over-refused. Not checked: harness runtime-dir
// grants, git worktree admin grants, flags a custom launcher command
// template adds (--allow, --write, --workdir-access), and learn mode —
// and a direct `omac sandbox run` never runs this gate. The cache scope
// leaf is injected below the root after this check and cannot contain it.
func refuseCacheRootInsideWritableGrants(stderr io.Writer, label string, policy *sandboxprofile.Profile, skip bool, workdir string, scratch privatetmp.Dirs) int {
	if skip {
		return ExitOK
	}
	root, err := pathutil.CacheDir()
	if err != nil {
		return ExitOK // a relative XDG_CACHE_HOME is the preflight's to refuse
	}
	for _, grant := range writableGrants(policy, workdir, scratch) {
		if !pathutil.Under(grant, root) {
			continue
		}
		fmt.Fprintf(stderr, "omac %s: the tool cache %s is inside the sandbox-writable %s.\n", label, root, grant)
		fmt.Fprintln(stderr, "  Every session in it could write any scope's cache, so one project can plant artifacts that another project's session builds or runs.")
		if os.Getenv("XDG_CACHE_HOME") == "" {
			fmt.Fprintln(stderr, "  XDG_CACHE_HOME is unset, so the tool cache sits at its default; point XDG_CACHE_HOME outside the sandbox-writable directory to move it.")
		} else {
			fmt.Fprintln(stderr, "  Point XDG_CACHE_HOME outside the sandbox-writable directory to move it.")
		}
		return ExitConfigInvalid
	}
	return ExitOK
}

// writableGrants expands the directories a launch under the given policy
// grants the sandboxed harness read-write (see the gate's comment for what
// this deliberately leaves out).
func writableGrants(policy *sandboxprofile.Profile, workdir string, scratch privatetmp.Dirs) []string {
	raw := scratch.Paths()
	// The baseline writes apply to every launch, resolved policy or not
	// (resolveGrants starts from base.Write for every policy), so the
	// gate checks them unconditionally; a launcher that applies no omac
	// baseline can only be over-refused.
	raw = append(raw, sandboxprofile.PlatformBaseline().Write...)
	if policy == nil {
		raw = append(raw, workdir)
	} else {
		raw = append(raw, policy.Filesystem.Write...)
		raw = append(raw, policy.Filesystem.Allow...)
		raw = append(raw, policy.Filesystem.AllowUnixDir...)
		switch policy.Workdir.Access {
		case sandboxprofile.AccessWrite, sandboxprofile.AccessReadWrite:
			raw = append(raw, workdir)
		}
	}
	var grants []string
	for _, p := range raw {
		// Anchored at the workdir like the sandbox's own grants, so a
		// relative grant is checked where the sandbox applies it.
		if abs, expErr := sandboxprofile.ExpandPathAt(workdir, p); expErr == nil {
			grants = append(grants, abs)
		}
	}
	return grants
}
