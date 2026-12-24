//go:build darwin

package sandboxrun

import (
	"os"
	"os/exec"
	"testing"
)

// The headless_browser profile rules must survive the whole path:
// profile -> grants -> GenerateSBPL -> sandbox-exec. Compiling with
// sandbox-exec applies the profile to /usr/bin/true, so exit 0 proves the
// generated SBPL is valid Seatbelt, not just well-formed text. Like the
// other darwin integration tests this needs a real sandbox and fails
// when run inside one (nested sandbox-exec is denied).
func TestSeatbeltHeadlessBrowserRulesCompileWithSandboxExec(t *testing.T) {
	g := &Grants{Workdir: t.TempDir(), ReadPaths: []string{"/usr/bin"}, SeatbeltHeadlessBrowser: true}
	if home, err := os.UserHomeDir(); err == nil {
		g.HomeDir = home
	}
	profile := GenerateSBPL(g)
	cmd := exec.Command("/usr/bin/sandbox-exec", "-p", profile, "--", "/usr/bin/true")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sandbox-exec rejected the generated profile: %v\n%s\n--- profile ---\n%s", err, out, profile)
	}
}
