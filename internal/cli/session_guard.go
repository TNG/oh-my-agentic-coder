package cli

import (
	"fmt"
	"io"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// refuseHiddenConfig writes the reason to stderr and returns true if it refused the command.
func refuseHiddenConfig(command string, stderr io.Writer) bool {
	dir, hidden := pathutil.SessionHiddenConfigDir()
	if !hidden {
		return false
	}
	fmt.Fprintf(stderr, "omac %q: this command cannot run in this omac session because the sandbox hides omac's configuration in %q.\n"+
		"  Run this command in a terminal outside the omac session.\n", command, dir)
	return true
}
