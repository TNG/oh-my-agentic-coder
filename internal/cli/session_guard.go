package cli

import (
	"fmt"
	"io"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// refuseHiddenConfig reports whether command must not run because this
// process is in a sandbox session that hides omac's config folder. There
// the command would find no profile, registrations or approvals and use
// omac's built-in defaults instead of the user's setup. It prints why to
// stderr.
func refuseHiddenConfig(command string, stderr io.Writer) bool {
	dir, hidden := pathutil.SessionHiddenConfigDir()
	if !hidden {
		return false
	}
	fmt.Fprintf(stderr, "omac %s: this omac session cannot see omac's configuration in %s; the sandbox hides it on purpose.\n"+
		"  Without it the command would use omac's built-in defaults instead of your setup.\n"+
		"  Run \"omac %s\" in a terminal outside the omac session.\n", command, dir, command)
	return true
}
