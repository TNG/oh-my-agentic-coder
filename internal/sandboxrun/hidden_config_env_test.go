package sandboxrun

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestRunTellsTheChildWhetherTheConfigFolderIsHidden(t *testing.T) {
	for _, tc := range []struct {
		name        string
		learn       bool
		unprotected bool
		wantHidden  bool
	}{
		{name: "protected by default", wantHidden: true},
		{name: "learn mode lifts filesystem restrictions", learn: true},
		{name: "override_deny lifts the protection", unprotected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("OMAC_CACHE_DIR", "")
			t.Setenv(pathutil.HiddenConfigDirsEnv, filepath.Join(t.TempDir(), "outer-session-config"))
			configDir := filepath.Join(home, ".config", "omac")
			filesystem := "{}"
			if tc.unprotected {
				filesystem = fmt.Sprintf(`{"override_deny":[%q]}`, configDir)
			}
			profileDir := filepath.Join(configDir, "sandbox-profiles")
			if err := os.MkdirAll(profileDir, 0o755); err != nil {
				t.Fatal(err)
			}
			profile := `{"workdir":{"access":"readwrite"},"network":{"mode":"blocked"},` +
				`"environment":{"allow_vars":["PATH"],"deny_vars":["OMAC_*"]},"filesystem":` + filesystem + `}`
			if err := os.WriteFile(filepath.Join(profileDir, "hidden.json"), []byte(profile), 0o644); err != nil {
				t.Fatal(err)
			}
			env := captureChildEnv(t)

			var stderr bytes.Buffer
			code := Run(Options{
				Flags:   &sandboxprofile.Flags{ProfileRef: "hidden", InnerArgv: []string{"true"}, Learn: tc.learn},
				Workdir: t.TempDir(),
				Stderr:  &stderr,
			})
			if code != 0 {
				t.Fatalf("Run exit code %d\n%s", code, stderr.String())
			}

			want := ""
			if tc.wantHidden {
				want = configDir
			}
			got := "<unset>"
			for _, kv := range *env {
				if value, found := strings.CutPrefix(kv, pathutil.HiddenConfigDirsEnv+"="); found {
					got = value
				}
			}
			if got != want {
				t.Fatalf("child config marker = %q, want %q", got, want)
			}
			t.Setenv(pathutil.HiddenConfigDirsEnv, got)
			if dir, hidden := pathutil.SessionHiddenConfigDir(); dir != want || hidden != tc.wantHidden {
				t.Errorf("SessionHiddenConfigDir() = (%q, %t), want (%q, %t)", dir, hidden, want, tc.wantHidden)
			}
		})
	}
}

func captureChildEnv(t *testing.T) *[]string {
	t.Helper()
	env := new([]string)
	old := runChild
	runChild = func(_ []string, childEnv []string, _ string, _ func(int)) (int, error) {
		*env = childEnv
		return 0, nil
	}
	t.Cleanup(func() { runChild = old })
	return env
}
