package sandboxprofile

import (
	"slices"
	"testing"
)

func TestSharedOpenCodePTYDirIsProtected(t *testing.T) {
	dir := SharedOpenCodePTYDir()
	if !slices.Contains(EffectiveProtectedPaths(PlatformBaseline(), nil), dir) {
		t.Errorf("%s is not a protected path", dir)
	}
	if slices.Contains(EffectiveProtectedPaths(PlatformBaseline(), []string{dir}), dir) {
		t.Errorf("override_deny of %s does not remove the protection", dir)
	}
}

func TestCreatedToHideIsLinuxOnlyAndAlwaysProtected(t *testing.T) {
	linux := linuxBaseline()
	if !slices.ContainsFunc(linux.CreatedToHide, func(d HiddenDir) bool { return d.Path == SharedOpenCodePTYDir() }) {
		t.Errorf("Linux does not create %s in order to hide it", SharedOpenCodePTYDir())
	}
	for _, dir := range linux.CreatedToHide {
		if !slices.Contains(linux.ProtectedPaths, dir.Path) {
			t.Errorf("%s is created to be hidden but is not a protected path", dir.Path)
		}
		if dir.Risk == "" {
			t.Errorf("%s has no risk text for the warning", dir.Path)
		}
	}
	for xdg, want := range map[string]string{"": "~/.local/share/omac", "/data": "$XDG_DATA_HOME/omac"} {
		t.Setenv("XDG_DATA_HOME", xdg)
		if !slices.ContainsFunc(linuxBaseline().CreatedToHide, func(d HiddenDir) bool { return d.Path == want }) {
			t.Errorf("with XDG_DATA_HOME=%q Linux does not create %s in order to hide it", xdg, want)
		}
	}
	// macOS blocks by path rule, which holds for a path that does not exist.
	if got := darwinBaseline().CreatedToHide; len(got) != 0 {
		t.Errorf("macOS creates %v, want nothing", got)
	}
}
