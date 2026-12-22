//go:build e2e || e2e_fast

package e2e

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/testbuild"
)

// buildOmac compiles the omac binary into a temp dir and returns its path.
//
// Lives in the e2e_fast build set (not just the full e2e build) because the
// model-free regression tests — serve_isolation_test.go in particular —
// drive the real compiled binary as a subprocess and must be runnable at
// PR time without a live LLM harness.
func buildOmac(t *testing.T) string {
	t.Helper()
	// OMAC_BIN lets a caller supply a prebuilt binary instead of compiling from
	// source — used by the "E2E: drift" omac@release matrix leg to exercise the
	// latest RELEASED omac against the latest harnesses. Unset ⇒ build main.
	if bin := os.Getenv("OMAC_BIN"); bin != "" {
		if _, err := os.Stat(bin); err != nil {
			t.Fatalf("OMAC_BIN=%q not usable: %v", bin, err)
		}
		t.Logf("using prebuilt omac binary from OMAC_BIN=%s", bin)
		return bin
	}
	return testbuild.Omac(t)
}

// e2eShortBase creates a short-lived base directory for a test's
// home/work/bin layout, outside every platform baseline's grants.
// Short, because on Linux the facade socket lives under XDG_STATE_HOME and
// a t.TempDir()-named path can exceed the unix-socket path limit. Outside
// the grants, because a home inside one fails every launch: in a write
// grant the cache-root gate refuses the default cache root
// ($HOME/.cache/omac, see internal/cli/cache_root_refusal.go), and in any
// grant the sandbox refuses the workdir data scope, whose shared folder
// $HOME/.local/share/omac the agent could then reach. The darwin baseline
// grants every temp tree, /tmp included, so there the base lies in the
// user's home.
func e2eShortBase(t *testing.T, pattern string) string {
	t.Helper()
	parent := "/tmp"
	if runtime.GOOS == "darwin" {
		hostHome, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		parent, pattern = hostHome, "."+pattern
	}
	base, err := os.MkdirTemp(parent, pattern)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	return base
}

// nestedInOmacSandbox reports whether the test process is itself running
// inside an omac sandbox. Two signals, both intentional:
//
//   - E2E_NESTED=1, set by scripts/e2e-local.sh when it detects OMAC_SOCKET.
//   - OMAC_SOCKET set directly in the env (the belt-and-suspenders path).
//
// The OMAC_SOCKET fallback is deliberate, not a leak: the whole point of
// the accommodations is to let an agent running inside an omac sandbox
// run the e2e suite. That agent inherits OMAC_SOCKET via allowance.go's
// EnvAllowVars (OMAC_* is passed through to the inner process), so when it
// shells out to `go test ./internal/e2e/` — whether via the wrapper or
// directly — the accommodations must apply or the tests fail (nested
// Seatbelt denied, SUN_LEN exceeded, postinstall blocked). The fallback
// ensures direct `go test` invocations work without the wrapper.
//
// The "leak" concern (a spawned agent running e2e unintentionally) is
// moot: if you're running e2e inside an omac sandbox, you want the
// accommodations; if you're not, OMAC_SOCKET is unset and nothing fires.
// CI never sets OMAC_SOCKET, so the accommodations never fire there.
//
// When true, the test accommodations are:
//   - `omac start`/`omac serve` run with --no-sandbox (macOS denies nested
//     Seatbelt profile application; Linux bwrap userns inside userns is
//     untested).
//   - TMPDIR is shortened so the facade's bridge.sock path stays under
//     macOS's 104-byte SUN_LEN limit.
//   - installHarness recovers from blocked postinstall scripts.
//
// Lives in the e2e_fast build set so serve_isolation_test.go (which runs
// under e2e_fast) can use it, not just the full e2e tests.
func nestedInOmacSandbox() bool {
	return os.Getenv("E2E_NESTED") == "1" || os.Getenv("OMAC_SOCKET") != ""
}

// shortTmpDirForNested returns a short TMPDIR path (/tmp/omac-e2e-<pid>)
// suitable for nested-sandbox runs, creating it if needed. Returns "" when
// not nested. The short path keeps the facade's bridge.sock under macOS's
// 104-byte SUN_LEN limit (the sandbox TMPDIR is a deep /var/folders/...
// path that exceeds it).
func shortTmpDirForNested(t *testing.T) string {
	t.Helper()
	if !nestedInOmacSandbox() {
		return ""
	}
	shortTmp := fmt.Sprintf("/tmp/omac-e2e-%d", os.Getpid())
	if err := os.MkdirAll(shortTmp, 0o755); err != nil {
		t.Fatalf("mkdir short TMPDIR %s: %v", shortTmp, err)
	}
	return shortTmp
}

// forceNoSandbox reports whether `omac start` should run with --no-sandbox
// for the given harness. True when the test is nested inside an omac
// sandbox — the inner sandbox (Seatbelt on macOS, bwrap on Linux) cannot
// be applied from inside an existing sandbox, so attempting it fails with
// EPERM/sandbox_apply. --no-sandbox is the only way to launch the inner
// command in that environment.
//
// Used by both runAgent/runAuditAgent (deciding the --no-sandbox flag on
// the omac start argv) AND by runSecurityAudit (deciding which assertion
// branch to take). Both must agree on this value: launching with
// --no-sandbox but asserting against sandbox-active behavior would fail
// every negative assertion (the agent ran unsandboxed, so secrets/env/fs
// are not denied). Keeping the decision in one function prevents the two
// call sites from drifting — the bug this replaced (sandboxActive :=
// !h.Sandbox.NoSandbox in runSecurityAudit, ignoring forceNoSandbox) did
// exactly that.
//
// Lives in fixtures.go (e2e || e2e_fast) so any e2e_fast file that later
// needs it compiles; the e2e-only smoke_test.go also uses it.
func forceNoSandbox(h harnessConfig) bool {
	if nestedInOmacSandbox() {
		return true
	}
	return h.Sandbox.NoSandbox
}

// withEnv returns env with the given key=value set, replacing any existing
// entry for key (rather than appending a duplicate). Used to override
// TMPDIR for nested-sandbox runs across all sites (buildAgentEnv,
// smoke_test.go's launch probe, serve_isolation_test.go's serve subprocess)
// — duplicate TMPDIR entries lead to undefined behavior across tools.
//
// Lives in the e2e_fast build set so serve_isolation_test.go can use it.
func withEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	set := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			out = append(out, prefix+value)
			set = true
		} else {
			out = append(out, kv)
		}
	}
	if !set {
		out = append(out, prefix+value)
	}
	return out
}

// syncBuffer is a goroutine-safe bytes.Buffer. Tests that drive `omac serve`
// as a long-lived subprocess read its captured output for diagnostics while
// os/exec's copier goroutine is still writing to it (the daemon runs until
// teardown), so a plain bytes.Buffer races — and CI runs the model-free slice
// under -race, where that race fails the test instead of reporting the real
// assertion. Lives in the e2e_fast build set so both slices can use it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
