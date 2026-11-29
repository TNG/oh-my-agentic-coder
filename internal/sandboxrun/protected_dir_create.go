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
// hide. It returns one warning per folder it could not create.
func createMissingProtectedDirs(g *Grants, dirs []string) (warnings []string) {
	for _, dir := range dirs {
		dir, err := sandboxprofile.ExpandPath(dir)
		if err != nil || !slices.Contains(g.ProtectedPaths, dir) || !g.grantCovers(dir) {
			continue
		}
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			warnings = append(warnings, fmt.Sprintf(
				"could not create %s (%v), so it is not hidden from this session: if another program creates it while the session runs, the session can reach it",
				dir, err))
		}
	}
	return warnings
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
