//go:build e2e || e2e_fast

package e2e

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// expectedHarnessNames is allHarnesses' expected content for the current
// GOOS: codex and codewhale are excluded on darwin (see allHarnesses; both
// are Rust CLIs whose HTTP clients are — codex confirmed, codewhale by
// analogy — incompatible with the macOS Seatbelt sandbox, issue #48).
func expectedHarnessNames() []string {
	names := []string{"opencode", "claude-code", "codex", "copilot", "pi", "codewhale"}
	if runtime.GOOS != "darwin" {
		return names
	}
	out := names[:0:0]
	for _, n := range names {
		if n != "codex" && n != "codewhale" {
			out = append(out, n)
		}
	}
	return out
}

func TestAllHarnessesMatchesExpectedCount(t *testing.T) {
	hs := allHarnesses()
	want := len(expectedHarnessNames())
	if len(hs) != want {
		t.Fatalf("expected %d harnesses, got %d", want, len(hs))
	}
}

// TestHarnessByName expects every harness to be resolvable by name on
// Linux, and every harness except codex on darwin.
func TestHarnessByName(t *testing.T) {
	for _, name := range expectedHarnessNames() {
		h, ok := harnessByName(name)
		if runtime.GOOS == "darwin" && name == "codex" {
			if ok {
				t.Fatalf("harnessByName(%q) should not be found on darwin", name)
			}
			continue
		}
		if !ok {
			t.Fatalf("harnessByName(%q) not found", name)
		}
		if h.Name != name {
			t.Fatalf("harnessByName(%q) returned %q", name, h.Name)
		}
	}
	if runtime.GOOS == "darwin" {
		if _, ok := harnessByName("codex"); ok {
			t.Fatal("harnessByName(\"codex\") should return false on darwin")
		}
	}
	if _, ok := harnessByName("nonexistent"); ok {
		t.Fatal("harnessByName should return false for unknown harness")
	}
}

func TestRunArgsNonEmpty(t *testing.T) {
	for _, h := range allHarnesses() {
		args := h.RunArgs("test prompt")
		if len(args) == 0 {
			t.Fatalf("%s: RunArgs returned empty", h.Name)
		}
	}
}

func TestWithHomeKeepsBunInstallOnPath(t *testing.T) {
	home := t.TempDir()
	hostBin := filepath.Join(t.TempDir(), "bin")
	for _, tt := range []struct {
		name string
		env  []string
		path []string
	}{
		{
			name: "host settings",
			env: []string{
				"PATH=" + hostBin,
				"XDG_CACHE_HOME=" + filepath.Join(hostBin, "cache"),
				"BUN_INSTALL=" + filepath.Join(hostBin, "bun"),
				"BUN_INSTALL_BIN=" + hostBin,
				"BUN_INSTALL_GLOBAL_DIR=" + filepath.Join(hostBin, "packages"),
			},
			path: []string{hostBin},
		},
		{name: "missing PATH"},
		{name: "empty PATH", env: []string{"PATH="}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := withHome(tt.env, home)
			var bunRoots, paths []string
			for _, entry := range env {
				key, value, _ := strings.Cut(entry, "=")
				switch key {
				case "BUN_INSTALL":
					bunRoots = append(bunRoots, value)
				case "PATH":
					paths = append(paths, value)
				case "BUN_INSTALL_BIN", "BUN_INSTALL_GLOBAL_DIR":
					t.Errorf("Bun can still redirect the global install via %s", key)
				}
			}
			if want := []string{filepath.Join(home, ".bun")}; !slices.Equal(bunRoots, want) {
				t.Fatalf("BUN_INSTALL values = %q, want %q", bunRoots, want)
			}
			wantBins := append([]string{
				filepath.Join(bunRoots[0], "bin"),
				filepath.Join(home, "bin"),
				filepath.Join(home, ".local", "bin"),
			}, tt.path...)
			wantPath := []string{strings.Join(wantBins, string(os.PathListSeparator))}
			if !slices.Equal(paths, wantPath) {
				t.Errorf("PATH values = %q, want %q", paths, wantPath)
			}
		})
	}
}

func names(hs []harnessConfig) []string {
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, h.Name)
	}
	return out
}
