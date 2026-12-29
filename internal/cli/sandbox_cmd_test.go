package cli

import (
	"os"
	"strings"
	"testing"
)

func TestInternalFlagsHidden(t *testing.T) {
	outF, _ := os.CreateTemp(t.TempDir(), "out")
	errF, _ := os.CreateTemp(t.TempDir(), "err")
	env := &Env{Stdout: outF, Stderr: errF}

	printSandboxUsage(errF)
	runSandboxRun([]string{"--bogus"}, env)

	text, err := os.ReadFile(errF.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), "usage: omac sandbox run") {
		t.Fatalf("usage line missing from output: %q", text)
	}
	for _, flag := range []string{"--deny-scan-limit", "--deny-scan-accept-incomplete", "--private-tmp", "--private-cache"} {
		if strings.Contains(string(text), flag) {
			t.Errorf("internal flag %s leaked into usage text:\n%s", flag, text)
		}
	}
}
