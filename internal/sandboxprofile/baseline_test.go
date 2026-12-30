package sandboxprofile

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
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
	for _, xdg := range []string{"", "/data"} {
		t.Setenv("XDG_DATA_HOME", xdg)
		base, err := appdata.HostDataBase(os.Getenv)
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(base, "omac")
		if !slices.ContainsFunc(linuxBaseline().CreatedToHide, func(d HiddenDir) bool {
			got, err := ExpandPath(d.Path)
			return err == nil && got == want
		}) {
			t.Errorf("with XDG_DATA_HOME=%q Linux does not create omac's data folder %s in order to hide it", xdg, want)
		}
	}
	// macOS blocks by path rule, which holds for a path that does not exist.
	if got := darwinBaseline().CreatedToHide; len(got) != 0 {
		t.Errorf("macOS creates %v, want nothing", got)
	}
}

func TestEffectiveProtectedPathsSkipsUnsetXDG(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	for name, b := range map[string]Baseline{
		"linux":  linuxBaseline(),
		"darwin": darwinBaseline(),
	} {
		t.Run(name, func(t *testing.T) {
			for _, p := range EffectiveProtectedPaths(b, nil) {
				if !filepath.IsAbs(p) {
					t.Errorf("non-absolute protected path %q", p)
				}
				if strings.Contains(p, "$XDG_") {
					t.Errorf("unexpanded XDG variable in protected path %q", p)
				}
				if p == "/omac" || strings.HasPrefix(p, "/rune-opencode") {
					t.Errorf("root-relative fallback path %q should have been skipped", p)
				}
			}
		})
	}
}

func TestExpandPathFirstSegmentVariable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OMAC_TEST_UNSET", "")

	if got, err := ExpandPath("$OMAC_TEST_UNSET/x"); !errors.Is(err, ErrEmptyExpansion) {
		t.Errorf("ExpandPath($OMAC_TEST_UNSET/x) = %q, %v; want ErrEmptyExpansion", got, err)
	}
	got, err := ExpandPath("${OMAC_TEST_UNSET}${HOME}/cache")
	if err != nil || got != filepath.Join(home, "cache") {
		t.Errorf("ExpandPath(${OMAC_TEST_UNSET}${HOME}/cache) = %q, %v; want %q, nil", got, err, filepath.Join(home, "cache"))
	}
}

// The human's IDE reads .idea/ and .vscode/ and runs tasks from them when the
// project is opened, so the workdir grant must carve them out, like .git/hooks
// (TNG/oh-my-agentic-coder#589).
func TestIDEProjectConfigIsWorkdirProtected(t *testing.T) {
	protected := map[string]bool{}
	for _, name := range workdirProtectedCommon() {
		protected[name] = true
	}
	for _, name := range []string{".idea", ".vscode"} {
		if !protected[name] {
			t.Errorf("%s is not in the workdir-protected basenames", name)
		}
	}
	if protected["src"] {
		t.Errorf("src must not be protected: it is ordinary project content")
	}
}
