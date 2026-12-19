package config

import (
	"path/filepath"
	"strings"
	"testing"
)

// Every harness must be installable in the microvm guest (design D7):
// a harness without a recipe fails there.
func TestEveryHarnessHasALinuxInstallRecipe(t *testing.T) {
	for _, h := range AllHarnesses() {
		if h.LinuxInstall == nil || h.LinuxInstall.NPMPackage == nil || h.LinuxInstall.NPMPackage("") == "" {
			t.Errorf("%s has no Linux install recipe", h.Name)
		}
		for _, p := range h.LinuxInstall.GuestOnlyPaths {
			if len(p) < 3 || p[:2] != "~/" {
				t.Errorf("%s: guest-only path %q is not below ~/", h.Name, p)
			}
		}
		for _, d := range h.LinuxInstall.GuestOnlyDirs {
			if !strings.HasPrefix(d.Path, "~/") && !filepath.IsAbs(d.Path) {
				t.Errorf("%s: guest-only folder %q is neither below ~/ nor absolute", h.Name, d.Path)
			}
			for _, f := range d.Shared {
				if strings.ContainsRune(f, '/') {
					t.Errorf("%s: shared entry %q is not a file name", h.Name, f)
				}
			}
		}
	}
}

func TestOpenCodePackageFollowsTheMajorVersion(t *testing.T) {
	h, _ := LookupHarness("opencode")
	if got := h.LinuxInstall.NPMPackage("1.18.29"); got != "opencode-ai" {
		t.Errorf("1.x: %s", got)
	}
	if got := h.LinuxInstall.NPMPackage("2.4.1"); got != "@opencode/cli" {
		t.Errorf("2.x: %s", got)
	}
}
