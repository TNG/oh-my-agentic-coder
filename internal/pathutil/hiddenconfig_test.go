package pathutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHiddenConfigDirsValue(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	homeConfig := filepath.Join(home, ".config", "omac")
	xdg := t.TempDir()
	xdgConfig := filepath.Join(xdg, "omac")

	for _, tc := range []struct {
		name      string
		xdg       string
		protected []string
		want      []string
	}{
		{"config folder protected", "", []string{homeConfig}, []string{homeConfig}},
		{"parent protected", "", []string{filepath.Join(home, ".config")}, []string{homeConfig}},
		{"nothing protected, as in learn mode", "", nil, nil},
		{"protection lifted by override_deny", "", []string{filepath.Join(home, ".ssh")}, nil},
		{"both spellings protected", xdg, []string{xdgConfig, homeConfig}, []string{xdgConfig, homeConfig}},
		{"only the home spelling protected", xdg, []string{homeConfig}, []string{homeConfig}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", tc.xdg)
			got := HiddenConfigDirsValue(tc.protected)
			if want := strings.Join(tc.want, string(os.PathListSeparator)); got != want {
				t.Errorf("HiddenConfigDirsValue(%q) = %q, want %q", tc.protected, got, want)
			}
		})
	}
}

func TestSessionHiddenConfigDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	homeConfig := filepath.Join(home, ".config", "omac")
	xdgConfig := filepath.Join(t.TempDir(), "omac")
	both := xdgConfig + string(os.PathListSeparator) + homeConfig

	for _, tc := range []struct {
		name       string
		hidden     string
		wantHidden bool
	}{
		{"outside a session", "", false},
		{"session hides the config folder", homeConfig, true},
		{"session hides another home's config folder", filepath.Join(t.TempDir(), ".config", "omac"), false},
		{"session dropped XDG_CONFIG_HOME, so the home spelling is read", both, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(HiddenConfigDirsEnv, tc.hidden)
			dir, hidden := SessionHiddenConfigDir()
			if hidden != tc.wantHidden {
				t.Fatalf("SessionHiddenConfigDir() hidden = %v, want %v", hidden, tc.wantHidden)
			}
			if hidden && dir != homeConfig {
				t.Errorf("SessionHiddenConfigDir() dir = %q, want %q", dir, homeConfig)
			}
		})
	}
}
