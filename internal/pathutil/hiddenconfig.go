package pathutil

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// HiddenConfigDirsEnv is set by omac sandbox run. It lists each
// spelling of omac's config folder that the sandbox hides, separated by
// os.PathListSeparator, and is empty when it hides none. Setting it even
// when empty replaces a value inherited from an outer session.
const HiddenConfigDirsEnv = "OMAC_HIDDEN_CONFIG_DIRS"

// HiddenConfigDirsValue returns the HiddenConfigDirsEnv value for a sandbox
// that protects the given paths: the spellings of the config folder
// (ConfigDir and LegacyConfigDir) that lie under one of them. It lists both
// because the session may see a different XDG_CONFIG_HOME than the host.
// It returns "" when the sandbox protects neither spelling, and also when ConfigDir cannot be resolved.
func HiddenConfigDirsValue(protected []string) string {
	var hidden []string
	for _, dir := range configDirSpellings() {
		if slices.ContainsFunc(protected, func(root string) bool { return Under(root, dir) }) {
			hidden = append(hidden, dir)
		}
	}
	return strings.Join(hidden, string(os.PathListSeparator))
}

// SessionHiddenConfigDir returns ConfigDir and true when HiddenConfigDirsEnv
// lists it, that is when this process runs in a sandbox session that cannot
// see the config folder it would read.
func SessionHiddenConfigDir() (string, bool) {
	value := os.Getenv(HiddenConfigDirsEnv)
	if value == "" {
		return "", false
	}
	dir, err := ConfigDir()
	if err != nil {
		return "", false
	}
	for _, hidden := range filepath.SplitList(value) {
		if sameDirectory(hidden, dir) {
			return dir, true
		}
	}
	return "", false
}

func configDirSpellings() []string {
	dir, err := ConfigDir()
	if err != nil {
		return nil
	}
	if legacy := LegacyConfigDir(); legacy != "" {
		return []string{dir, legacy}
	}
	return []string{dir}
}
