package plugin

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestDesktopPluginFiles(t *testing.T) {
	files := DesktopPluginFiles("0.17.0")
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
	if !strings.Contains(manifest, "version = \"0.17.0\"\n") {
		t.Errorf("plugin.toml did not adopt omac version:\n%s", manifest)
	}
	if got := string(DesktopPluginFiles("v0.17.1-next")["plugin.toml"]); !strings.Contains(got, "version = \"0.17.1-next\"\n") {
		t.Errorf("plugin.toml did not strip leading v:\n%s", got)
	}
	for _, invalid := range []string{"", "dev", "1.0\"bad"} {
		if got := string(DesktopPluginFiles(invalid)["plugin.toml"]); !strings.Contains(got, "version = \"0.1.0-dev\"\n") {
			t.Errorf("DesktopPluginFiles(%q) did not fall back to default version:\n%s", invalid, got)
		}
	}
	// The Desktop accepts lowercase letters, digits and hyphens.
	if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(DesktopPluginID) {
		t.Errorf("DesktopPluginID %q is not a valid Desktop plugin id", DesktopPluginID)
	}
	files["app.js"][0] ^= 1
	if DesktopPluginFiles("0.17.0")["app.js"][0] == files["app.js"][0] {
		t.Error("DesktopPluginFiles returns the embedded bytes, which a caller could change")
	}
}
