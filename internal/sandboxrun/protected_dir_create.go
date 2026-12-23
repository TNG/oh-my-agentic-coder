package sandboxrun

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// createMissingProtectedDirs creates each of dirs that is missing, still
// protected and covered by a grant, so that the backend finds a folder to
// hide. Missing parents are created too: the grant can cover a parent that
// does not exist yet, such as ~/.local/share under a grant on the home
// folder. Whatever else is already at the path can be hidden too. It returns
// one warning per path where nothing exists after the attempt.
func createMissingProtectedDirs(g *Grants, dirs []sandboxprofile.HiddenDir) (warnings []string) {
	for _, dir := range dirs {
		path, err := sandboxprofile.ExpandPath(dir.Path)
		if err != nil || !slices.Contains(g.ProtectedPaths, path) || !g.grantCovers(path) {
			continue
		}
		if err := os.MkdirAll(path, 0o700); err != nil && !exists(path) {
			warnings = append(warnings, fmt.Sprintf(
				"could not create %s (%v), so omac cannot block it. %s To avoid this, remove the grant that covers it from your profile.",
				path, withoutPath(err), dir.Risk))
		}
	}
	return warnings
}

// withoutPath drops the operation and path that os errors carry, because the
// warning already names the path.
func withoutPath(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

func (g *Grants) grantCovers(path string) bool {
	for _, grants := range [][]string{g.ReadPaths, g.WritePaths, g.AllowPaths} {
		for _, grant := range grants {
			if isUnder(path, grant) {
				return true
			}
		}
	}
	return false
}
