package plugin

import (
	"bytes"
	"embed"
	"io/fs"
	"regexp"
	"strings"
)

// DesktopPluginID is the id of omac's plugin for OpenCode Desktop 2.6.4 and
// later, and the name of its folder in the Desktop's plugins folder.
const DesktopPluginID = "omac"

//go:embed assets/desktop
var desktopPlugin embed.FS

var (
	pluginSemverRE   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	manifestVerLineRE = regexp.MustCompile(`(?m)^version = "[^"\n]*"$`)
)

// DesktopPluginFiles returns the files of omac's OpenCode Desktop plugin by
// name. When version is a valid SemVer string (with or without a leading "v"),
// plugin.toml's version field is set to it so the installed plugin matches
// omac's published version; otherwise the embedded default is kept.
func DesktopPluginFiles(version string) map[string][]byte {
	out := map[string][]byte{}
	entries, err := fs.ReadDir(desktopPlugin, "assets/desktop")
	if err != nil {
		panic(err) // embedded at build time
	}
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	hasValidVersion := pluginSemverRE.MatchString(v)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := desktopPlugin.ReadFile("assets/desktop/" + e.Name())
		if err != nil {
			panic(err)
		}
		if e.Name() == "plugin.toml" && hasValidVersion {
			data = manifestVerLineRE.ReplaceAll(data, []byte(`version = "`+v+`"`))
		} else {
			data = bytes.Clone(data)
		}
		out[e.Name()] = data
	}
	return out
}
