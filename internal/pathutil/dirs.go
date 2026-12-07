package pathutil

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// The path segments below $HOME that name omac's state and cache
// directories. The XDG-aware helpers and their home-only twins share them,
// so the two spellings cannot drift apart.
var (
	stateHomeElems = []string{".local", "state", "omac"}
	cacheHomeElems = []string{".cache", "omac"}
)

// StateDir returns the directory that holds omac's per-user state and logs
// (the sandbox log on every platform; the audit log on Linux, and on macOS
// when XDG_STATE_HOME is set): $XDG_STATE_HOME/omac when the variable is
// set, else $HOME/.local/state/omac.
func StateDir() (string, error) {
	return xdgOrHomeDir("XDG_STATE_HOME", stateHomeElems...)
}

// HomeStateDir returns $HOME/.local/state/omac, the state directory
// ignoring any XDG_STATE_HOME redirect: where omac's logs lived before
// the redirect. `omac diagnose` points users there.
func HomeStateDir() (string, error) {
	return homeJoin(stateHomeElems...)
}

// CacheDir returns the root of omac's per-user tool cache:
// $XDG_CACHE_HOME/omac when the variable is set, else $HOME/.cache/omac.
// Cache scopes live in digest-named subdirectories of it.
func CacheDir() (string, error) {
	return xdgOrHomeDir("XDG_CACHE_HOME", cacheHomeElems...)
}

// LegacyCacheDir returns $HOME/.cache/omac when XDG_CACHE_HOME redirects
// CacheDir elsewhere, and "" when both spellings name the same directory
// (directly, through a symlink, or across a case-insensitive volume) or
// cannot be resolved. A tree there is leftover space from before the
// redirect.
func LegacyCacheDir() string {
	current, err := CacheDir()
	if err != nil {
		return ""
	}
	legacy, err := homeJoin(cacheHomeElems...)
	if err != nil {
		return ""
	}
	if sameDirectory(current, legacy) {
		return ""
	}
	return legacy
}

// sameDirectory reports whether a and b name the same directory: the
// dev+ino identity when both stat — which also recognizes a case-variant
// spelling on a case-insensitive volume — falling back to the
// canonical-spelling comparison when either path does not.
// sameDirectory reports whether a and b name the same directory: the
// dev+ino identity when both stat — which also recognizes a case-variant
// spelling on a case-insensitive volume — falling back to the
// canonical-spelling comparison when either path does not.
func sameDirectory(a, b string) bool {
	ai, aerr := os.Stat(a)
	bi, berr := os.Stat(b)
	if aerr == nil && berr == nil {
		as, aok := ai.Sys().(*syscall.Stat_t)
		bs, bok := bi.Sys().(*syscall.Stat_t)
		if aok && bok {
			return as.Dev == bs.Dev && as.Ino == bs.Ino
		}
	}
	return Canonical(a) == Canonical(b)
}

// homeJoin joins elems below $HOME, failing when the OS cannot resolve the
// home directory.
func homeJoin(elems ...string) (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(append([]string{home}, elems...)...), nil
}

// xdgOrHomeDir joins "omac" onto $name when it is set to an absolute path,
// else joins homeElems onto $HOME. A relative value fails with a
// *RelativeXDGPathError instead of resolving against the folder omac
// happens to be started from.
func xdgOrHomeDir(name string, homeElems ...string) (string, error) {
	if err := CheckXDGPathsAbsolute(name); err != nil {
		return "", err
	}
	if xdg := os.Getenv(name); xdg != "" {
		return filepath.Join(xdg, "omac"), nil
	}
	return homeJoin(homeElems...)
}

// homeDir returns $HOME, failing when the OS cannot resolve it or it is
// empty: paths below the home directory must not silently fall back to
// the directory omac happens to be started from.
func homeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if home == "" {
		return "", errors.New("home directory is empty")
	}
	return home, nil
}
