// Package opencodestate updates the local OpenCode Desktop app's saved
// state, so `omac serve --for-opencode-desktop` can list its server there.
package opencodestate

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// desktopAppIDs are the Desktop's release channels; each keeps its own
// data directory.
var desktopAppIDs = []string{"ai.opencode.desktop", "ai.opencode.desktop.beta"}

// existingDesktopDirs returns every Desktop 1.x/2.x data directory present
// on disk, stable channel first, without duplicates.
func existingDesktopDirs(home string) []string {
	return existingDirs(home, desktopAppIDs, desktopDataCandidates)
}

// existingDirs returns the candidates of every app ID that are directories
// on disk, in order, without duplicates. A symlink in place of a directory
// is skipped, so a link planted there cannot point omac's writes at another
// folder.
func existingDirs(home string, appIDs []string, candidates func(home, appID string) []string) []string {
	var out []string
	var infos []os.FileInfo
	seen := map[string]bool{}
	for _, appID := range appIDs {
		for _, dir := range candidates(home, appID) {
			if seen[dir] {
				continue
			}
			seen[dir] = true
			fi, err := os.Lstat(dir)
			if err != nil || !fi.IsDir() {
				continue
			}
			dup := false
			for _, prev := range infos {
				if os.SameFile(prev, fi) {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			infos = append(infos, fi)
			out = append(out, dir)
		}
	}
	return out
}

// SymlinkedDesktopDirs returns the Desktop data dirs (of every generation)
// that are symlinks, which omac skips (see existingDirs), so a caller can
// tell why it found no Desktop.
func SymlinkedDesktopDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	check := func(appIDs []string, candidates func(home, appID string) []string) {
		for _, appID := range appIDs {
			for _, dir := range candidates(home, appID) {
				if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 && !seen[dir] {
					seen[dir] = true
					out = append(out, dir)
				}
			}
		}
	}
	check(desktopAppIDs, desktopDataCandidates)
	check(runeAppIDs, runeDataCandidates)
	return out
}

// desktopDataCandidates lists where the Desktop (an Electron app) may keep
// its data: Electron's userData, which is ~/Library/Application Support/<id>
// on macOS and $XDG_CONFIG_HOME (~/.config)/<id> on Linux, plus the XDG data
// dir of older layouts. Every platform's candidates are listed, so the Lstat
// check in existingDesktopDirs finds the real one on any host and tests stay
// platform-independent. Most likely first.
func desktopDataCandidates(home, appID string) []string {
	dirs := []string{
		filepath.Join(home, "Library", "Application Support", appID),
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		dirs = append(dirs, filepath.Join(x, appID))
	}
	dirs = append(dirs, filepath.Join(home, ".config", appID))
	if x := os.Getenv("XDG_DATA_HOME"); x != "" {
		dirs = append(dirs, filepath.Join(x, appID))
	}
	return append(dirs, filepath.Join(home, ".local", "share", appID))
}

// unwrapValue returns the inner JSON when raw is a JSON-encoded string
// (the Desktop store's common double-encoding), otherwise raw itself.
func unwrapValue(raw json.RawMessage) []byte {
	var asString string
	if json.Unmarshal(raw, &asString) == nil {
		return []byte(asString)
	}
	return raw
}
