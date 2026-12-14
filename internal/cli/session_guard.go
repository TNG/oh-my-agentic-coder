package cli

import (
	"fmt"
	"io"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// refuseHiddenConfig reports whether command must not run because this
// process is in a sandbox session that hides omac's config folder, and
// prints why to stderr.
func refuseHiddenConfig(command string, stderr io.Writer) bool {
	dir, hidden := pathutil.SessionHiddenConfigDir()
	if !hidden {
		return false
	}
	fmt.Fprintf(stderr, "omac %s: this omac session cannot see omac's configuration in %s; the sandbox hides it on purpose.\n"+
		"  Run this command in a terminal outside the omac session.\n", command, dir)
	return true
}
