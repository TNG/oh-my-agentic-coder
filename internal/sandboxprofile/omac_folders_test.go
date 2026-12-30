package sandboxprofile

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// TestOmacFoldersAreProtected fails when this platform's baseline does not
// hide a folder where omac keeps its configuration, its logs or the data of
// every workdir. Each folder comes from the function that decides it, with
// the XDG variables unset and set. A new such folder has to be added to the
// list.
func TestOmacFoldersAreProtected(t *testing.T) {
	folders := map[string]func() (string, error){
		"config":           pathutil.ConfigDir,
		"state":            pathutil.StateDir,
		"unredirected log": pathutil.HomeStateDir,
		"audit": func() (string, error) {
			dir, _ := audit.DefaultDir()
			return dir, nil
		},
		"data": func() (string, error) {
			base, err := appdata.HostDataBase(os.Getenv)
			return filepath.Join(base, "omac"), err
		},
	}
	for _, redirected := range []bool{false, true} {
		t.Setenv("HOME", t.TempDir())
		for _, name := range pathutil.XDGBaseDirVars() {
			value := ""
			if redirected {
				value = filepath.Join(t.TempDir(), name)
			}
			t.Setenv(name, value)
		}
		var protected []string
		for _, p := range EffectiveProtectedPaths(PlatformBaseline(), nil) {
			if exp, err := ExpandPath(p); err == nil {
				protected = append(protected, exp)
			}
		}
		for name, folder := range folders {
			dir, err := folder()
			if err != nil {
				t.Fatalf("%s folder: %v", name, err)
			}
			if !slices.ContainsFunc(protected, func(p string) bool { return pathutil.Under(p, dir) }) {
				t.Errorf("omac's %s folder %s is not protected (XDG variables set: %v)", name, dir, redirected)
			}
		}
	}
}
