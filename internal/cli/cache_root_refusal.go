package cli

import (
	"fmt"
	"io"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// refuseCacheRootInsideWritableGrants stops a launch when omac's persistent
// tool-cache root resolves inside a directory the sandbox gets read-write
// (the workdir, the sandbox tmp). The broad grant would hand the confined
// agent the whole cache root, so a session could plant artifacts — a
// package tree with an install script, compiler objects — that another
// project's session under a different profile later builds or runs, with
// no approval step in between. Only per-scope leaves are meant to be
// writable; the root itself must stay outside every writable grant.
//
// bypassed covers --no-sandbox (serve also --no-inner): without a sandbox
// there is nothing to reach the cache from.
//
// shortcut: only the grants named by the caller are checked; a multi-dir
// serve grants additional folders per session, so extend the call there
// once such a layout can name the cache root.
func refuseCacheRootInsideWritableGrants(stderr io.Writer, label string, bypassed bool, writableGrants ...string) int {
	if bypassed {
		return ExitOK
	}
	root, err := pathutil.CacheDir()
	if err != nil {
		return ExitOK // a relative XDG_CACHE_HOME is the preflight's to refuse
	}
	for _, grant := range writableGrants {
		if grant == "" || !pathutil.Under(grant, root) {
			continue
		}
		fmt.Fprintf(stderr, "omac %s: the tool-cache root %s is inside the sandbox-writable %s.\n", label, root, grant)
		fmt.Fprintln(stderr, "  Every session in it could write any scope's cache, so one project can plant artifacts that another project's session builds or runs.")
		fmt.Fprintln(stderr, "  Set XDG_CACHE_HOME outside the sandbox-writable directory, or unset it.")
		return ExitConfigInvalid
	}
	return ExitOK
}
