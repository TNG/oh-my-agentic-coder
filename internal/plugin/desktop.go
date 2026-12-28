package plugin

import (
	"embed"
	"io/fs"
)

// DesktopPluginID is the id of omac's plugin for OpenCode Desktop 2.6 and
// later, and the name of its folder in the Desktop's plugins folder.
const DesktopPluginID = "omac"

//go:embed assets/desktop
var desktopPlugin embed.FS

// DesktopPluginFiles returns the files of omac's OpenCode Desktop plugin by
// name. The plugin lists the servers omac serve --for-opencode-desktop
// runs; see assets/desktop/servers.js.
func DesktopPluginFiles() map[string][]byte {
	out := map[string][]byte{}
	entries, err := fs.ReadDir(desktopPlugin, "assets/desktop")
	if err != nil {
		panic(err) // embedded at build time
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := desktopPlugin.ReadFile("assets/desktop/" + e.Name())
		if err != nil {
			panic(err)
		}
		out[e.Name()] = data
	}
	return out
}
