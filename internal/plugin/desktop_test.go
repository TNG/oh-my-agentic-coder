package plugin

import (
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
