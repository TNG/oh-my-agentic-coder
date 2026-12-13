package cli

import (
	"slices"
	"testing"
)

func TestHarnessServerPortIsAListenPortOnlyForMicroVM(t *testing.T) {
	builtin := []string{"omac", "sandbox", "run", "--profile", "default", "--", "opencode"}
	got := injectHarnessServerPort(builtin, "4096")
	if slices.Contains(got, "--listen-port") || !slices.Contains(got, "--open-port") {
		t.Fatalf("builtin: %v", got)
	}

	microvm := []string{"omac", "sandbox", "run", "--runtime", "microvm", "--profile", "default", "--", "opencode"}
	got = injectHarnessServerPort(microvm, "4096")
	dash := slices.Index(got, "--")
	for _, flag := range []string{"--open-port", "--listen-port"} {
		i := slices.Index(got, flag)
		if i < 0 || i > dash || got[i+1] != "4096" {
			t.Fatalf("microvm: %s 4096 missing before --: %v", flag, got)
		}
	}

	inner := []string{"omac", "sandbox", "run", "--", "tool", "--runtime", "microvm"}
	if usesMicroVMRuntime(inner) {
		t.Fatal("an inner command's argument selected the runtime")
	}
	if !usesMicroVMRuntime([]string{"omac", "sandbox", "run", "--runtime=microvm", "--", "x"}) {
		t.Fatal("--runtime=microvm not recognized")
	}
}
