package cli

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

// TestMain installs go-keyring's in-memory mock provider for the whole
// package test binary. Without it, tests that resolve skill secrets depend
// on the host's OS keyring backend: on a headless CI runner (no Secret
// Service / D-Bus) keyring.Get returns an I/O error rather than
// keyring.ErrNotFound, which makes serve-mode activation classify a skill
// with a missing required secret as "broken" instead of
// "pending-credentials" (see TestActivatePendingCredentials).
//
// The mock returns ErrNotFound for absent keys and stores Set values in
// memory, which is exactly the deterministic behavior these tests assume.
//
// It also clears every harness config-home override (CLAUDE_CONFIG_DIR and
// friends): tests fake $HOME, but an ambient override names an absolute
// path and would survive the fake.
//
// It redirects ptySocketParent to a per-run folder under $TMPDIR, so the PTY
// folder helper's unit tests and the tests that build the omac binary do not
// depend on /tmp. Launch tests still need a writable /tmp, like the other
// launch tests, because the facade socket path there must stay short. When
// TMPDIR itself is too long for that socket, it moves to /tmp for the run
// (see runWithShortTMPDIR).
//
// It also acts as the native launcher stand-in when exec'd as `sandbox run`
// (see captureSandboxRun), and as a healthy sidecar (see
// writeTestSidecarManifest).
func TestMain(m *testing.M) {
	testenv.ClearXDGBaseDirs()
	if isSandboxRunCapture() {
		captureSandboxRun()
	}
	if len(os.Args) == 3 && os.Args[1] == testSidecarArg {
		serveTestSidecar(os.Args[2])
	}
	// A launch test whose native profile reaches exec runs {{self}}, which is
	// this test binary; without this exit it would rerun the whole suite.
	if len(os.Args) > 1 && os.Args[1] == "sandbox" {
		os.Exit(97)
	}
	keyring.MockInit()
	// doctor tests check doctor, not whether this host can run bubblewrap.
	checkSandboxPlatform = func() error { return nil }
	clearHarnessHomeEnvs()
	os.Exit(runWithShortTMPDIR(func() int {
		return runWithShortRuntimeDir(func() int { return runWithTestPTYSocketParent(m) })
	}))
}

// launchSocketPathLen is the length of the longest Unix socket path a launch
// creates below TMPDIR: the facade's <TMPDIR>/omac/omac-serve-<n>/bridge.sock.
func launchSocketPathLen(tmp string) int {
	return len(filepath.Join(tmp, "omac", "omac-serve-4294967295", "bridge.sock"))
}

// requireLaunchSocket skips a test that launches omac locally, and fails it
// in CI, when the facade's Unix socket below TMPDIR would be too long for
// macOS and runWithShortTMPDIR could not move TMPDIR to /tmp.
func requireLaunchSocket(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "darwin" && launchSocketPathLen(os.TempDir()) >= 104 {
		testenv.SkipOrFailCI(t, "TMPDIR %s is too long for the facade's Unix socket, and /tmp is not writable", os.TempDir())
	}
}

// runWithShortTMPDIR runs the tests with TMPDIR in /tmp when the given TMPDIR
// is too long for the sockets a launch creates below it (104 bytes on
// macOS), e.g. inside a sandbox that has its own temp folder. Where /tmp is
// not writable, TMPDIR stays and the launch tests report the socket error.
func runWithShortTMPDIR(run func() int) int {
	if launchSocketPathLen(os.TempDir()) < 104 {
		return run()
	}
	dir, err := os.MkdirTemp("/tmp", "omac-t-")
	if err != nil {
		return run()
	}
	defer os.RemoveAll(dir)
	os.Setenv("TMPDIR", dir)
	return run()
}

// runWithShortRuntimeDir sets XDG_RUNTIME_DIR to a short /tmp folder on
// Linux when it is unset or too long for the facade's Unix socket (108 bytes
// on Linux), preventing fallback to a long $HOME/.local/state/omac/run path
// in headless environments.
func runWithShortRuntimeDir(run func() int) int {
	if runtime.GOOS != "linux" {
		return run()
	}
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" && launchSocketPathLen(rt) < 108 {
		return run()
	}
	dir, err := os.MkdirTemp("/tmp", "omac-rt-")
	if err != nil {
		return run()
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)
	os.Setenv("XDG_RUNTIME_DIR", dir)
	return run()
}

// testSidecarArg makes this test binary run as a sidecar: it answers every
// request, including the health check, with 200.
const testSidecarArg = "omac-test-sidecar"

func serveTestSidecar(port string) {
	err := http.ListenAndServe("127.0.0.1:"+port, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// writeTestSidecarManifest writes an omac.yaml whose sidecar is this test
// binary, so a launch can start the skill for real.
func writeTestSidecarManifest(t *testing.T, dir, name string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	writeSidecarManifest(t, dir, name, exe, testSidecarArg, "${SIDECAR_PORT}")
}

func runWithTestPTYSocketParent(m *testing.M) int {
	parent, err := os.MkdirTemp("", "omac-t-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(parent)
	ptySocketParent = parent
	return m.Run()
}

func clearHarnessHomeEnvs() {
	for _, name := range config.HomeEnvNames() {
		os.Unsetenv(name)
	}
}

// isSandboxRunCapture reports whether this test binary was exec'd as the
// native launcher (`{{self}} sandbox run ...`) by a launch test that set
// OMAC_TEST_ARGS and OMAC_TEST_ENV.
func isSandboxRunCapture() bool {
	return len(os.Args) > 2 && os.Args[1] == "sandbox" && os.Args[2] == "run" &&
		os.Getenv("OMAC_TEST_ARGS") != "" && os.Getenv("OMAC_TEST_ENV") != ""
}

// captureSandboxRun records the argv and environment of the native launcher
// the way the capture script does for custom launchers, then exits.
func captureSandboxRun() {
	args := strings.Join(os.Args[1:], "\n") + "\n"
	env := strings.Join(os.Environ(), "\n") + "\n"
	if os.WriteFile(os.Getenv("OMAC_TEST_ARGS"), []byte(args), 0o600) != nil ||
		os.WriteFile(os.Getenv("OMAC_TEST_ENV"), []byte(env), 0o600) != nil {
		os.Exit(2)
	}
	os.Exit(0)
}
