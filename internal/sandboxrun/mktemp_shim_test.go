package sandboxrun

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func pathEnv(value string) func(string) string {
	return func(key string) string {
		if key == "PATH" {
			return value
		}
		return ""
	}
}

func shimFolders(t *testing.T, root string) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(root, "omac-shims-*"))
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

func TestSetupMktempShim(t *testing.T) {
	root := t.TempDir()
	flags := &sandboxprofile.Flags{PrivateTmp: filepath.Join(root, "omac-sandbox-tmp-1")}
	grants := &Grants{}
	injected := map[string]string{}

	cleanup, err := setupMktempShim("darwin", flags, grants, injected, pathEnv("/usr/bin:/bin"))
	if err != nil {
		t.Fatal(err)
	}

	dirs := shimFolders(t, root)
	if len(dirs) != 1 {
		t.Fatalf("wrapper folders beside the private temp directory: %v, want one", dirs)
	}
	dir := dirs[0]
	info, err := os.Stat(filepath.Join(dir, "mktemp"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o555 {
		t.Errorf("wrapper has permission %o, want 555 (executable, not writable)", perm)
	}
	if !slices.Contains(grants.ReadPaths, dir) {
		t.Errorf("ReadPaths = %v, want the wrapper folder %s", grants.ReadPaths, dir)
	}
	if slices.Contains(grants.AllowPaths, dir) || slices.Contains(grants.WritePaths, dir) {
		t.Errorf("the session may write the wrapper folder: allow %v, write %v", grants.AllowPaths, grants.WritePaths)
	}
	if want := dir + ":/usr/bin:/bin"; injected["PATH"] != want {
		t.Errorf("PATH = %q, want %q", injected["PATH"], want)
	}

	cleanup()
	if left := shimFolders(t, root); len(left) != 0 {
		t.Errorf("cleanup left %v", left)
	}
}

func TestSetupMktempShimKeepsToolBinOrder(t *testing.T) {
	root := t.TempDir()
	flags := &sandboxprofile.Flags{PrivateTmp: filepath.Join(root, "omac-sandbox-tmp-1")}
	injected := map[string]string{"PATH": "/usr/bin:/cache/uv/bin"}

	cleanup, err := setupMktempShim("darwin", flags, &Grants{}, injected, pathEnv("/usr/bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	if want := shimFolders(t, root)[0] + ":/usr/bin:/cache/uv/bin"; injected["PATH"] != want {
		t.Errorf("PATH = %q, want %q", injected["PATH"], want)
	}
}

func TestSetupMktempShimFailureIsAnError(t *testing.T) {
	flags := &sandboxprofile.Flags{PrivateTmp: filepath.Join(t.TempDir(), "missing", "omac-sandbox-tmp-1")}
	grants := &Grants{}
	injected := map[string]string{}

	if _, err := setupMktempShim("darwin", flags, grants, injected, pathEnv("/usr/bin")); err == nil {
		t.Fatal("no error although the wrapper folder could not be created")
	}
	if _, set := injected["PATH"]; set || len(grants.ReadPaths) != 0 {
		t.Errorf("PATH = %q, ReadPaths = %v; want nothing changed", injected["PATH"], grants.ReadPaths)
	}
}

func TestSetupMktempShimWithoutPathChangesNothing(t *testing.T) {
	root := t.TempDir()
	flags := &sandboxprofile.Flags{PrivateTmp: filepath.Join(root, "omac-sandbox-tmp-1")}
	grants := &Grants{}
	injected := map[string]string{}

	cleanup, err := setupMktempShim("darwin", flags, grants, injected, pathEnv(""))
	if err != nil {
		t.Fatal(err)
	}
	cleanup()

	if _, set := injected["PATH"]; set || len(grants.ReadPaths) != 0 || len(shimFolders(t, root)) != 0 {
		t.Errorf("PATH = %q, ReadPaths = %v, folders = %v; want nothing changed", injected["PATH"], grants.ReadPaths, shimFolders(t, root))
	}
}

func TestSetupMktempShimOffDarwinChangesNothing(t *testing.T) {
	root := t.TempDir()
	cases := map[string]struct {
		goos  string
		flags sandboxprofile.Flags
	}{
		"linux":                    {"linux", sandboxprofile.Flags{PrivateTmp: filepath.Join(root, "omac-sandbox-tmp-1")}},
		"no private temp on macOS": {"darwin", sandboxprofile.Flags{}},
	}
	for name, tc := range cases {
		grants := &Grants{}
		injected := map[string]string{}
		cleanup, err := setupMktempShim(tc.goos, &tc.flags, grants, injected, pathEnv("/usr/bin"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cleanup()
		if len(injected) != 0 || len(grants.ReadPaths) != 0 || len(shimFolders(t, root)) != 0 {
			t.Errorf("%s: injected = %v, ReadPaths = %v; want nothing changed", name, injected, grants.ReadPaths)
		}
	}
}
