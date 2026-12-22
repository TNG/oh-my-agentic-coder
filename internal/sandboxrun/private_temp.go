package sandboxrun

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"

	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// createPrivateTemp is replaced in tests.
var createPrivateTemp = privatetmp.Create

// ensurePrivateTemp gives a macOS launch that was handed no pair its own, so
// a direct `omac sandbox run` is isolated like a session started by
// `omac start`. cleanup removes only a pair created here: a handed-over pair
// belongs to the launching command.
func ensurePrivateTemp(goos string, f *sandboxprofile.Flags) (cleanup func(), err error) {
	noop := func() {}
	if goos != "darwin" || f.PrivateTmp != "" {
		return noop, nil
	}
	dirs, err := createPrivateTemp()
	if err != nil {
		return noop, err
	}
	f.PrivateTmp, f.PrivateCache = dirs.Temp, dirs.Cache
	return dirs.Remove, nil
}

// openPrivateTemp adds what a session needs to work with its private temp and
// cache directory: the variables that point there, read access to the xcrun
// cache and the mktemp wrapper.
func openPrivateTemp(goos string, f *sandboxprofile.Flags, grants *Grants, env map[string]string, getenv func(string) string) (cleanup func(), err error) {
	maps.Copy(env, privateTempEnv(f))
	if file := xcrunCacheFile(goos, f); file != "" {
		grants.ReadFiles = append(grants.ReadFiles, file)
	}
	return setupMktempShim(goos, f, grants, env, getenv)
}

// xcrunCacheFile is the one file of the user's temp directory a macOS
// session may read. The /usr/bin developer shims (git, make, clang) look
// their tool up there on every call and print two errors when they cannot.
// The rule grants reading only: the file maps tool names to the paths that
// the shims execute, also outside the sandbox.
func xcrunCacheFile(goos string, f *sandboxprofile.Flags) string {
	if goos != "darwin" || f.PrivateTmp == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(f.PrivateTmp), "xcrun_db")
}

// privateTempEnv points the session at its own temp directory and, when it
// has one, at its own cache directory.
func privateTempEnv(f *sandboxprofile.Flags) map[string]string {
	if f.PrivateTmp == "" {
		return nil
	}
	env := map[string]string{"TMPDIR": f.PrivateTmp}
	pair := privatetmp.Dirs{Temp: f.PrivateTmp, Cache: f.PrivateCache}
	if suffix := pair.Suffix(); suffix != "" {
		env[privatetmp.SuffixEnv] = suffix
	}
	return env
}

// checkPrivateDirs stops a launch whose private directories are missing:
// grant resolution would drop them without a word, and the session would
// start with TMPDIR pointing at a folder it cannot use. It also refuses a
// symlink: the directories lie in a folder other programs write to, and the
// profile would grant the link's target.
func checkPrivateDirs(f *sandboxprofile.Flags) error {
	for _, d := range []struct{ what, dir string }{
		{"private temp directory", f.PrivateTmp},
		{"private cache directory", f.PrivateCache},
	} {
		if d.dir == "" {
			continue
		}
		info, err := os.Lstat(d.dir)
		switch {
		case err != nil:
		case info.Mode()&fs.ModeSymlink != 0:
			err = errors.New("is a symbolic link")
		case !info.IsDir():
			err = errors.New("not a directory")
		}
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		if err != nil {
			return fmt.Errorf("%s %s: %w", d.what, d.dir, err)
		}
	}
	return nil
}

// injectedFirst looks a variable up in the values the child will get before
// falling back to this process's environment.
func injectedFirst(injected map[string]string, getenv func(string) string) func(string) string {
	return func(key string) string {
		if v, ok := injected[key]; ok {
			return v
		}
		return getenv(key)
	}
}
