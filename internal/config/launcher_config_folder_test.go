package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeGlobalConfig(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, GlobalFileName), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadLauncherReadsGlobalConfigFromXDGConfigHome(t *testing.T) {
	home := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	writeGlobalConfig(t, filepath.Join(xdg, "omac"), "audit:\n  strict: true\n")
	writeGlobalConfig(t, filepath.Join(home, ".config", "omac"), "audit:\n  enabled: false\n")

	lc, path, err := LoadLauncher(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(xdg, "omac", GlobalFileName); path != want {
		t.Errorf("loaded %q, want %q", path, want)
	}
	if !lc.Audit.Strict {
		t.Error("audit.strict from the config folder was not applied")
	}
	if !lc.Audit.AuditEnabled() {
		t.Error("audit.enabled:false from ~/.config/omac was applied although XDG_CONFIG_HOME points elsewhere")
	}
}

func TestLoadLauncherAcceptsEmptyGlobalConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	writeGlobalConfig(t, filepath.Join(home, ".config", "omac"), "")

	lc, _, err := LoadLauncher(t.TempDir())
	if err != nil {
		t.Fatalf("an empty config.yaml must load as a config without settings: %v", err)
	}
	if !lc.Audit.AuditEnabled() {
		t.Error("empty config.yaml changed the audit default")
	}
}

// A caller that skips the CLI entry point must not get compiled-in defaults
// for the sandbox and audit settings because the variable is malformed.
func TestLoadLauncherFailsOnRelativeXDGConfigHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "conf")

	if _, _, err := LoadLauncher(t.TempDir()); err == nil {
		t.Fatal("LoadLauncher accepted a relative XDG_CONFIG_HOME and fell back to defaults")
	}
}
