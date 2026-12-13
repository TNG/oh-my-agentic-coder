package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestMicroVMGlobalConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeConfig(t, filepath.Join(home, ".config", "omac", "config.yaml"), `
sandbox:
  microvm:
    image: ~/vm
    cpus: 6
    memory_mib: 8192
    vfkit: /opt/homebrew/bin/vfkit
    cache_disk_gib: 32
    cache_conflict: temporary
`)
	lc, _, err := LoadLauncher(t.TempDir())
	if err != nil {
		t.Fatalf("LoadLauncher: %v", err)
	}
	want := MicroVMConfig{Image: "~/vm", CPUs: 6, MemoryMiB: 8192, Vfkit: "/opt/homebrew/bin/vfkit", CacheDiskGiB: 32, CacheConflict: "temporary"}
	if lc.Sandbox.MicroVM != want {
		t.Fatalf("MicroVM = %+v, want %+v", lc.Sandbox.MicroVM, want)
	}
}

// A project must not choose the image that runs the agent.
func TestSecurityWorkdirConfigCannotSetMicroVM(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	workdir := t.TempDir()
	writeConfig(t, filepath.Join(workdir, ".opencode", "oh-my-agentic-coder.yaml"), `
sandbox:
  microvm:
    image: /tmp/attacker-image
    vfkit: /tmp/attacker-vfkit
`)
	lc, _, err := LoadLauncher(workdir)
	if err != nil {
		t.Fatalf("LoadLauncher: %v", err)
	}
	if lc.Sandbox.MicroVM != (MicroVMConfig{}) {
		t.Fatalf("a workdir config set sandbox.microvm: %+v", lc.Sandbox.MicroVM)
	}
}

func TestMicroVMConfigRejectsInvalidValues(t *testing.T) {
	for _, tc := range []struct{ yaml, want string }{
		{"cpus: -1", "cpus"},
		{"memory_mib: 256", "memory_mib"},
		{"image: vm/images", "image"},
		{"vfkit: bin/vfkit", "vfkit"},
		{"cache_disk_gib: 1", "cache_disk_gib"},
		{"cache_conflict: share", "cache_conflict"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			writeConfig(t, filepath.Join(home, ".config", "omac", "config.yaml"), "sandbox:\n  microvm:\n    "+tc.yaml+"\n")
			_, _, err := LoadLauncher(t.TempDir())
			if err == nil || !strings.Contains(err.Error(), "sandbox.microvm."+tc.want) {
				t.Fatalf("err = %v, want one naming sandbox.microvm.%s", err, tc.want)
			}
		})
	}
	if err := (MicroVMConfig{Vfkit: "vfkit"}).validate(); err != nil {
		t.Fatalf("bare program name refused: %v", err)
	}
}
