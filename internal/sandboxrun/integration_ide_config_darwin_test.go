//go:build darwin

package sandboxrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// IDE config in the workdir root stays readable but cannot be changed,
// created, moved or replaced; subfolders are out of scope.
func TestIntegrationWorkdirIDEConfigReadOnly(t *testing.T) {
	g := testGrants(t)
	wd := g.Workdir
	vscode := filepath.Join(wd, ".vscode")
	if err := os.Mkdir(vscode, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vscode, "settings.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var err error
	if g.ReadOnlyPaths, err = g.workdirReadOnlyPaths(); err != nil {
		t.Fatal(err)
	}

	run := func(script string) string {
		t.Helper()
		out, _ := runSandboxed(t, g, "/bin/sh", "-c", "cd "+wd+" && "+script)
		return out
	}
	if out := run("echo x > main.go && echo control-written"); !strings.Contains(out, "control-written") {
		t.Fatalf("control: the workdir is not writable (%q)", out)
	}
	if out := run("cat .vscode/settings.json && echo readable"); !strings.Contains(out, "readable") {
		t.Errorf(".vscode must stay readable, got %q", out)
	}
	for _, script := range []string{
		"echo x >> .vscode/settings.json",
		"echo x > .vscode/tasks.json",
		"echo x > .VSCODE/tasks.json",
		"echo x > .v\u017fcode/tasks.json",
		"mv .vscode vscode.moved",
		"ln .vscode/settings.json hl",
		"mkdir .idea",
		"mkdir -p staged && mv staged .run",
		"echo {} > proj.code-workspace",
	} {
		if out := run(script + " && echo succeeded"); strings.Contains(out, "succeeded") {
			t.Errorf("%q must fail in the workdir root, got %q", script, out)
		}
	}
	if out := run("mkdir -p sub/.vscode && echo x > sub/.vscode/tasks.json && echo nested-written"); !strings.Contains(out, "nested-written") {
		t.Errorf("subfolders are out of scope and must stay writable, got %q", out)
	}
}
