//go:build darwin

package sandboxrun

import (
	"fmt"
	"os/exec"
	"sync"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

var seatbeltProbe = sync.OnceValue(func() error {
	out, err := exec.Command(sandboxExecPath, "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput()
	if err != nil {
		return fmt.Errorf("sandbox-exec cannot apply a profile here (%v: %s), e.g. inside another sandbox", err, out)
	}
	return nil
})

// requireSeatbelt skips an integration test locally, and fails it in CI,
// when sandbox-exec cannot apply a profile. Without the probe, such a test
// fails for the wrong reason, or passes: a command that never ran also
// looks denied.
func requireSeatbelt(t *testing.T) {
	t.Helper()
	if err := seatbeltProbe(); err != nil {
		testenv.SkipOrFailCI(t, "%v", err)
	}
}
