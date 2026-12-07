package pathutil

import (
	"errors"
	"os"
	"path/filepath"
)

// StateDir returns the directory that holds omac's per-user state and logs
// (the sandbox log, and on Linux the audit log): $XDG_STATE_HOME/omac when
// the variable is set, else $HOME/.local/state/omac.
func StateDir() (string, error) {
	return xdgOrHomeDir("XDG_STATE_HOME", ".local", "state", "omac")
}

// HomeStateDir returns $HOME/.local/state/omac, the state directory
// ignoring any XDG_STATE_HOME redirect: where omac's logs lived before
// the redirect. `omac diagnose` points users there.
func HomeStateDir() (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "omac"), nil
}

// CacheDir returns the root of omac's per-user tool cache:
// $XDG_CACHE_HOME/omac when the variable is set, else $HOME/.cache/omac.
// Cache scopes live in digest-named subdirectories of it.
func CacheDir() (string, error) {
	return xdgOrHomeDir("XDG_CACHE_HOME", ".cache", "omac")
}

// LegacyCacheDir returns $HOME/.cache/omac when XDG_CACHE_HOME redirects
// CacheDir elsewhere, and "" when both spellings name the same directory
// (directly or via symlink) or cannot be resolved. A tree there is
// leftover space from before the redirect.
func LegacyCacheDir() string {
	current, err := CacheDir()
	if err != nil {
		return ""
	}
	legacy, err := homeCacheDir()
	if err != nil || Canonical(legacy) == Canonical(current) {
		return ""
	}
	return legacy
}

func homeCacheDir() (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cache", "omac"), nil
}

// xdgOrHomeDir joins "omac" onto $name when it is set to an absolute path,
// else joins homeElem onto $HOME. A relative value fails with a
// *RelativeXDGPathError instead of resolving against the folder omac
// happens to be started from.
func xdgOrHomeDir(name string, homeElem ...string) (string, error) {
	if err := CheckXDGPathsAbsolute(name); err != nil {
		return "", err
	}
	if xdg := os.Getenv(name); xdg != "" {
		return filepath.Join(xdg, "omac"), nil
	}
	home, err := homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(append([]string{home}, homeElem...)...), nil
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
