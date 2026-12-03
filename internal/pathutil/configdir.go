package pathutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// XDGBaseDirVars lists the XDG base-directory variables omac reads on this
// platform. The spec requires absolute values; a relative one would resolve
// against the directory omac happens to be started from.
func XDGBaseDirVars() []string {
	vars := []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"}
	if runtime.GOOS == "linux" {
		vars = append(vars, "XDG_RUNTIME_DIR")
	}
	return vars
}

// RelativeXDGPathError reports an XDG base-directory variable whose value is
// not an absolute path.
type RelativeXDGPathError struct {
	Var   string
	Value string
}

func (e *RelativeXDGPathError) Error() string {
	return fmt.Sprintf("%s must be an absolute path, but is %q", e.Var, e.Value)
}

// CheckXDGPathsAbsolute returns a *RelativeXDGPathError for the first of
// names that is set, non-empty and not absolute.
func CheckXDGPathsAbsolute(names ...string) error {
	for _, name := range names {
		if value := os.Getenv(name); value != "" && !filepath.IsAbs(value) {
			return &RelativeXDGPathError{Var: name, Value: value}
		}
	}
	return nil
}

// ConfigDir returns the one directory that holds omac's user-level config:
// $XDG_CONFIG_HOME/omac when the variable is set, else $HOME/.config/omac.
func ConfigDir() (string, error) {
	if err := CheckXDGPathsAbsolute("XDG_CONFIG_HOME"); err != nil {
		return "", err
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "omac"), nil
	}
	return homeConfigDir()
}

// LegacyConfigDir returns $HOME/.config/omac when XDG_CONFIG_HOME redirects
// ConfigDir somewhere else, and "" when both are the same directory or
// cannot be resolved. Config found only there must not be used.
func LegacyConfigDir() string {
	current, err := ConfigDir()
	if err != nil {
		return ""
	}
	legacy, err := homeConfigDir()
	if err != nil || Canonical(legacy) == Canonical(current) {
		return ""
	}
	return legacy
}

func homeConfigDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if home == "" {
		return "", errors.New("home directory is empty")
	}
	return filepath.Join(home, ".config", "omac"), nil
}

// SandboxProfilesDirName is the folder inside ConfigDir that holds the
// sandbox profiles.
const SandboxProfilesDirName = "sandbox-profiles"

// SandboxProfilesDir returns the sandbox-profiles folder in ConfigDir.
func SandboxProfilesDir() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, SandboxProfilesDirName), nil
}

// SandboxProfileHint names a sandbox profile file in a message that tells
// the user which file to edit, for example fileName "default.json". A path
// below the home directory is shortened to ~/…, the form the docs use.
func SandboxProfileHint(fileName string) string {
	dir, err := SandboxProfilesDir()
	if err != nil {
		return fileName + " in omac's " + SandboxProfilesDirName + " folder"
	}
	path := filepath.Join(dir, fileName)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if rel, err := filepath.Rel(home, path); err == nil && filepath.IsLocal(rel) {
			return filepath.Join("~", rel)
		}
	}
	return path
}
