//go:build e2e && !linux

package e2e

import "testing"

const linuxOnly = "not run on this platform: the test drives OpenCode in a Linux pseudo-terminal"

func TestE2EOpenCodeRecovery(t *testing.T) {
	t.Skip(linuxOnly)
}

func testOpenCodeContinuation(t *testing.T, _ string) {
	t.Skip(linuxOnly)
}
