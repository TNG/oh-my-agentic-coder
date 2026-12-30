package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestDesktopPluginFiles(t *testing.T) {
	files := DesktopPluginFiles()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"app.js", "init.js", "plugin.toml", "servers.js"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("files = %v, want %v", names, want)
	}
	manifest := string(files["plugin.toml"])
	if !strings.Contains(manifest, `id = "`+DesktopPluginID+`"`+"\n") {
		t.Errorf("plugin.toml does not name the id %q omac installs it under:\n%s", DesktopPluginID, manifest)
	}
	// The Desktop accepts lowercase letters, digits and hyphens.
	if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(DesktopPluginID) {
		t.Errorf("DesktopPluginID %q is not a valid Desktop plugin id", DesktopPluginID)
	}
	files["app.js"][0] ^= 1
	if DesktopPluginFiles()["app.js"][0] == files["app.js"][0] {
		t.Error("DesktopPluginFiles returns the embedded bytes, which a caller could change")
	}
}

// TestDesktopPluginVersionMatchesContentHash fails whenever any embedded
// plugin file changes without also updating the pinned version/hash pair.
// plugin.toml keeps its own version (independent of omac's release version)
// so Desktop only prompts to restart and re-enable the plugin when plugin
// files actually change.
func TestDesktopPluginVersionMatchesContentHash(t *testing.T) {
	const (
		wantVersion = "1.1.0"
		wantHash    = "126bf96e335621528a5f66823074a4b94f1a11e2d5f5fd60dc3e932917230483"
	)
	files := DesktopPluginFiles()
	manifest := string(files["plugin.toml"])
	if !strings.Contains(manifest, `version = "`+wantVersion+`"`+"\n") {
		t.Fatalf("plugin.toml version != %q:\n%s", wantVersion, manifest)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	h := sha256.New()
	for _, name := range names {
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write(files[name])
		h.Write([]byte{0})
	}
	gotHash := hex.EncodeToString(h.Sum(nil))
	if gotHash != wantHash {
		t.Fatalf("Desktop plugin files changed (hash = %s, want %s); bump version in assets/desktop/plugin.toml and update wantVersion/wantHash in this test", gotHash, wantHash)
	}
}
