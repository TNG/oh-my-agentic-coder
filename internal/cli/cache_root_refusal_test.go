package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
)

// Gate subtests compare paths only, so "outside" locations never need to
// exist: pathutil.Canonical resolves the deepest existing ancestor, and a
// path under a fixed fake root is outside every baseline write tree on
// every platform (t.TempDir is NOT: on macOS it lives under /var/folders,
// which the darwin baseline grants read-write).
const (
	outsideWorkdir = "/omac-gate-test-outside-workdir"
	outsideRoot    = "/omac-gate-test-outside-cache/omac-root"
)

// outsideBaselineCacheHome points the persistent cache root at a /tmp
// path no sandbox can write, so a full launch clears the cache-root
// gate. t.TempDir cannot serve: on macOS it lives under $TMPDIR, which
// the darwin baseline grants the sandbox read-write; tests that repoint
// TMPDIR at their own short dir inherit that grant for it too. /tmp
// stays outside the baseline on every platform. The launch creates the
// root below the returned path itself; a test needing the directory on
// disk (to plant a file in it) creates it from the path.
func outsideBaselineCacheHome(t *testing.T) string {
	t.Helper()
	dir := "/tmp/omac-cli-cache-home-" +
		strings.NewReplacer(string(filepath.Separator), "_").Replace(t.Name())
	t.Setenv("XDG_CACHE_HOME", dir)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestRefuseCacheRootInsideWritableGrants(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	scratch := privatetmp.Dirs{Temp: t.TempDir(), Cache: t.TempDir()}
	readWrite := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}

	refuse := func(t *testing.T, policy *sandboxprofile.Profile, workdir string) (int, string) {
		t.Helper()
		var stderr bytes.Buffer
		code := refuseCacheRootInsideWritableGrants(&stderr, "start", policy, false, workdir, scratch)
		return code, stderr.String()
	}

	t.Run("refuses when the root is inside the workdir grant", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideWorkdir, ".cache"))
		code, msg := refuse(t, readWrite, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
		for _, want := range []string{
			"omac start",
			filepath.Join(outsideWorkdir, ".cache", "omac"),
			outsideWorkdir,
			"Point XDG_CACHE_HOME",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("message lacks %q: %q", want, msg)
			}
		}
		if strings.Contains(msg, "unset it") {
			t.Errorf("message offers unsetting although XDG_CACHE_HOME is set: %q", msg)
		}
	})

	t.Run("refuses when the root is inside the sandbox tmp", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(scratch.Temp, "cache"))
		code, msg := refuse(t, readWrite, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
		if !strings.Contains(msg, scratch.Temp) {
			t.Errorf("message lacks the sandbox tmp grant: %q", msg)
		}
	})

	t.Run("names the unset variable when the default root is the conflict", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", "")
		t.Setenv("HOME", filepath.Join(outsideWorkdir, "home"))
		code, msg := refuse(t, readWrite, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
		if !strings.Contains(msg, "XDG_CACHE_HOME is unset") {
			t.Errorf("message lacks the unset explanation: %q", msg)
		}
		if strings.Contains(msg, "unset it") {
			t.Errorf("message offers unsetting although XDG_CACHE_HOME is already unset: %q", msg)
		}
	})

	t.Run("allows when the root is outside every grant", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", outsideRoot)
		code, msg := refuse(t, readWrite, outsideWorkdir)
		if code != ExitOK {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitOK, msg)
		}
	})

	t.Run("allows a read-only workdir", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideWorkdir, ".cache"))
		read := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessRead}}
		code, msg := refuse(t, read, outsideWorkdir)
		if code != ExitOK {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitOK, msg)
		}
	})

	t.Run("allows a workdir the policy grants nothing", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideWorkdir, ".cache"))
		for _, access := range []string{sandboxprofile.AccessNone, ""} {
			none := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: access}}
			code, msg := refuse(t, none, outsideWorkdir)
			if code != ExitOK {
				t.Fatalf("access %q: code = %d, want %d; stderr %q", access, code, ExitOK, msg)
			}
		}
	})

	t.Run("refuses a profile write grant containing the root", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideRoot, "nested"))
		policy := &sandboxprofile.Profile{
			Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessRead},
			Filesystem: sandboxprofile.Filesystem{Write: []string{outsideRoot}},
		}
		code, msg := refuse(t, policy, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
	})

	t.Run("refuses a profile allow grant containing the root", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideRoot, "nested"))
		policy := &sandboxprofile.Profile{
			Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessRead},
			Filesystem: sandboxprofile.Filesystem{Allow: []string{outsideRoot}},
		}
		code, msg := refuse(t, policy, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
	})

	t.Run("refuses a root inside the darwin temp baseline", func(t *testing.T) {
		if runtime.GOOS != "darwin" {
			t.Skip("the baseline's write paths are a darwin concern")
		}
		t.Setenv("XDG_CACHE_HOME", filepath.Join(os.TempDir(), "omac-gate-test-cache"))
		// The policy grants nothing itself; only the baseline applies.
		none := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessNone}}
		code, msg := refuse(t, none, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
	})

	t.Run("refuses a unix-dir grant containing the root", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideRoot, "nested"))
		policy := &sandboxprofile.Profile{
			Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessRead},
			Filesystem: sandboxprofile.Filesystem{AllowUnixDir: []string{outsideRoot}},
		}
		code, msg := refuse(t, policy, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
	})

	t.Run("refuses a write-only workdir grant containing the root", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideWorkdir, ".cache"))
		policy := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessWrite}}
		code, msg := refuse(t, policy, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
	})

	t.Run("falls back to workdir, tmp and baseline when the policy is unresolved", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideWorkdir, ".cache"))
		if code, msg := refuse(t, nil, outsideWorkdir); code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
		t.Setenv("XDG_CACHE_HOME", outsideRoot)
		if code, msg := refuse(t, nil, outsideWorkdir); code != ExitOK {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitOK, msg)
		}
		if runtime.GOOS == "darwin" {
			// The baseline writes apply to every launch, so a nil policy
			// must not let a root under the platform temp tree pass.
			t.Setenv("XDG_CACHE_HOME", filepath.Join(os.TempDir(), "omac-gate-test-cache"))
			if code, msg := refuse(t, nil, outsideWorkdir); code != ExitConfigInvalid {
				t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
			}
		}
	})

	t.Run("absolutises a relative grant instead of skipping it", func(t *testing.T) {
		// ExpandPath resolves "relative-grant" against the working
		// directory; without that step the containment check silently
		// skips a relative grant (pathutil.Under cannot relate it to an
		// absolute root). The grant needs no directory on disk.
		grantsDir := t.TempDir()
		t.Chdir(grantsDir)
		t.Setenv("XDG_CACHE_HOME", filepath.Join(grantsDir, "relative-grant", "omac-cache"))
		policy := &sandboxprofile.Profile{
			Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessNone},
			Filesystem: sandboxprofile.Filesystem{Write: []string{"relative-grant"}},
		}
		code, msg := refuse(t, policy, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
		if !strings.Contains(msg, filepath.Join(grantsDir, "relative-grant")) {
			t.Errorf("message lacks the absolutised grant: %q", msg)
		}
	})

	t.Run("refuses when the root is inside the session's cache directory", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(scratch.Cache, "xdg"))
		code, msg := refuse(t, readWrite, outsideWorkdir)
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, msg)
		}
	})

	t.Run("allows when no sandbox will run", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", filepath.Join(outsideWorkdir, ".cache"))
		var stderr bytes.Buffer
		if code := refuseCacheRootInsideWritableGrants(&stderr, "start", readWrite, true, outsideWorkdir, scratch); code != ExitOK {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitOK, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}
	})
}

// stageCaptureLauncher writes a launcher config whose "capture" sandbox
// profile runs scriptPath instead of a real sandbox, so a launch can be
// driven end to end without spawning one.
func stageCaptureLauncher(t *testing.T, home, scriptPath string) {
	t.Helper()
	configPath := filepath.Join(home, ".config", "omac", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	configText := fmt.Sprintf("sandbox:\n  default_profile: capture\n  profiles:\n    capture:\n      command: [%q, %q, %q, %q]\n", scriptPath, "--", "{{inner_cmd}}", "{{inner_args}}")
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestWritableGrantsCoverResolveGrants ties the gate's writable-set copy
// to its source: every path the resolved grants hand the sandbox
// read-write must lie inside an entry writableGrants returns, so the
// next writable-grant source fails CI at the gate instead of shipping
// past it — the drift class that produced F10 and F18 inside this PR,
// and issue #564 before it.
func TestWritableGrantsCoverResolveGrants(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	workdir := t.TempDir()
	writeGrant := t.TempDir()
	allowGrant := t.TempDir()
	unixDir := t.TempDir()
	policy := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{
			Write:        []string{writeGrant},
			Allow:        []string{allowGrant},
			AllowUnixDir: []string{unixDir},
		},
	}
	grants, err := sandboxrun.ResolveGrants(policy, workdir, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate := writableGrants(policy, workdir, privatetmp.Dirs{Temp: "/omac-gate-test-outside-sandbox-tmp"})
	for _, path := range append(append([]string{}, grants.WritePaths...), grants.AllowPaths...) {
		covered := false
		for _, grant := range gate {
			if pathutil.Under(grant, path) {
				covered = true
				break
			}
		}
		if !covered {
			t.Errorf("resolved writable grant %s is outside the gate's checked set %v", path, gate)
		}
	}
}

func TestStartRefusesCacheRootInsideWorkdir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	workdir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(workdir, ".cache"))

	capturePath := filepath.Join(t.TempDir(), "capture")
	if err := os.WriteFile(capturePath, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	stageCaptureLauncher(t, home, capturePath)

	harness, ok := config.LookupHarness("claude")
	if !ok {
		t.Fatal("claude harness missing")
	}
	env, stderr := launchTestEnv(t, workdir)
	code := runLaunch(env, launchOpts{label: "start", harness: harness, innerCmdOverride: "/bin/true"})
	out := stderr()
	if code != ExitConfigInvalid {
		t.Fatalf("runLaunch() = %d, want %d\nstderr:\n%s", code, ExitConfigInvalid, out)
	}
	if !strings.Contains(out, "the tool cache ") {
		t.Errorf("stderr = %q, want the cache-root refusal", out)
	}
}

func TestStartEphemeralCacheStillRefusesRootInsideWorkdir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	workdir := t.TempDir()
	// --ephemeral-cache moves only this session's own cache scope into
	// the per-launch tmp; the sandbox keeps every grant, so a persistent
	// root inside the workdir must keep being refused.
	t.Setenv("XDG_CACHE_HOME", filepath.Join(workdir, ".cache"))

	capturePath := filepath.Join(t.TempDir(), "capture")
	if err := os.WriteFile(capturePath, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	stageCaptureLauncher(t, home, capturePath)

	harness, ok := config.LookupHarness("claude")
	if !ok {
		t.Fatal("claude harness missing")
	}
	env, stderr := launchTestEnv(t, workdir)
	code := runLaunch(env, launchOpts{label: "start", harness: harness, innerCmdOverride: "/bin/true", ephemeralCache: true})
	out := stderr()
	if code != ExitConfigInvalid {
		t.Fatalf("runLaunch() = %d, want %d\nstderr:\n%s", code, ExitConfigInvalid, out)
	}
	if !strings.Contains(out, "the tool cache ") {
		t.Errorf("stderr = %q, want the cache-root refusal", out)
	}
}

func TestStartAllowsCacheInsideReadOnlyWorkdir(t *testing.T) {
	// The runtime dir must stay short for the bridge socket's path limit.
	shortTmp := shortTmpDir(t)
	t.Setenv("XDG_RUNTIME_DIR", shortTmp)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	// The cache root sits inside the workdir, so the workdir itself must
	// stay outside every baseline write tree: on macOS t.TempDir lives
	// inside one, and the baseline grant would refuse this layout
	// regardless of the profile.
	workdir, err := os.MkdirTemp("/tmp", "omac-cli-read-workdir-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(workdir) })
	// A read-only workdir leaves the agent no way to write a cache root
	// inside it, so the gate must let this layout launch normally. Only
	// the native sandbox can prove that: its resolved plan policy is what
	// tells the gate the workdir is read-only, while an external launcher
	// leaves the policy nil and the gate must keep refusing (it cannot
	// know what an unconfined child can write).
	t.Setenv("XDG_CACHE_HOME", filepath.Join(workdir, ".cache"))
	stageProfile(t, home, `{"workdir": {"access": "read"}}`)
	stageBuiltinLauncher(t, home)
	// The launcher child execs {{self}} — this test binary — whose TestMain
	// answers a native `sandbox run` exec with the sentinel exit 97. Capture
	// mode (OMAC_TEST_ARGS/OMAC_TEST_ENV) makes it record the launcher argv
	// and exit 0 instead (see captureSandboxRun), so the launch completes.
	argsPath := filepath.Join(t.TempDir(), "args")
	envPath := filepath.Join(t.TempDir(), "env")
	t.Setenv("OMAC_TEST_ARGS", argsPath)
	t.Setenv("OMAC_TEST_ENV", envPath)

	harness, ok := config.LookupHarness("claude")
	if !ok {
		t.Fatal("claude harness missing")
	}
	env, stderr := launchTestEnv(t, workdir)
	code := runLaunch(env, launchOpts{label: "start", harness: harness, innerCmdOverride: "/bin/true"})
	out := stderr()
	if code != ExitOK {
		t.Fatalf("runLaunch() = %d, want %d\nstderr:\n%s", code, ExitOK, out)
	}
	if strings.Contains(out, "the tool cache ") {
		t.Errorf("read-only workdir was refused over its cache root:\n%s", out)
	}
	captured, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("read captured launcher argv: %v", err)
	}
	if !strings.Contains(string(captured), "/bin/true") {
		t.Errorf("captured launcher argv = %q, want it to carry the inner command /bin/true", captured)
	}
}

// stageBuiltinLauncher writes a launcher config selecting omac's native
// sandbox (`omac sandbox run --profile default`), the launcher whose plan
// resolves the staged profile into the policy the cache-root gate checks.
func stageBuiltinLauncher(t *testing.T, home string) {
	t.Helper()
	configPath := filepath.Join(home, ".config", "omac", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	configText := "sandbox:\n  default_profile: builtin\n  profiles:\n    builtin:\n      command: [\"{{self}}\", sandbox, run, --profile, default, --, \"{{inner_cmd}}\", \"{{inner_args}}\"]\n"
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestServeRefusesCacheRootInsideLaunchWorkdir(t *testing.T) {
	isolateHome(t)
	workdir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(workdir, ".cache"))

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	stageBuiltinLauncher(t, home)

	env, stderr := launchTestEnv(t, workdir)
	code := runServe([]string{"claude", "--inner", "/bin/true"}, env)
	out := stderr()
	if code != ExitConfigInvalid {
		t.Fatalf("runServe() = %d, want %d\nstderr:\n%s", code, ExitConfigInvalid, out)
	}
	if !strings.Contains(out, "the tool cache ") {
		t.Errorf("stderr = %q, want the cache-root refusal", out)
	}
}

func TestServeEphemeralCacheStillRefusesRootInsideWorkdir(t *testing.T) {
	isolateHome(t)
	workdir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(workdir, ".cache"))

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	stageBuiltinLauncher(t, home)

	env, stderr := launchTestEnv(t, workdir)
	// --ephemeral-cache changes only this session's own cache scope, so
	// serve's skip composition must keep the gate active.
	code := runServe([]string{"claude", "--ephemeral-cache", "--inner", "/bin/true"}, env)
	out := stderr()
	if code != ExitConfigInvalid {
		t.Fatalf("runServe() = %d, want %d\nstderr:\n%s", code, ExitConfigInvalid, out)
	}
	if !strings.Contains(out, "the tool cache ") {
		t.Errorf("stderr = %q, want the cache-root refusal", out)
	}
}

// TestServeDoesNotPassSandboxLogToOpaqueLauncher pins the native-only
// contract on the serve path too: an opaque external launcher rejects
// omac's --sandbox-log flag.
func TestServeDoesNotPassSandboxLogToOpaqueLauncher(t *testing.T) {
	isolateHome(t)
	outsideBaselineCacheHome(t)
	workdir := t.TempDir()

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	argsPath := filepath.Join(t.TempDir(), "args")
	t.Setenv("OMAC_TEST_ARGS", argsPath)
	capturePath := filepath.Join(t.TempDir(), "capture")
	if err := os.WriteFile(capturePath, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$OMAC_TEST_ARGS\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	stageCaptureLauncher(t, home, capturePath)

	env, stderr := launchTestEnv(t, workdir)
	code := runServe([]string{"claude", "--inner", "/bin/true"}, env)
	out := stderr()
	if code != ExitOK {
		t.Fatalf("runServe() = %d, want %d\nstderr:\n%s", code, ExitOK, out)
	}
	captured, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("read captured launcher argv: %v", err)
	}
	if strings.Contains(string(captured), "--sandbox-log") {
		t.Errorf("captured launcher argv = %q, must not carry --sandbox-log", captured)
	}
}

func TestServeWorkdirFlagDoesNotHideLaunchWorkdir(t *testing.T) {
	isolateHome(t)
	workdir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(workdir, ".cache"))

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	stageBuiltinLauncher(t, home)

	env, stderr := launchTestEnv(t, workdir)
	// The flag only pre-activates a served folder; the sandbox is granted
	// the launch workdir, so the gate must check it either way.
	code := runServe([]string{"claude", "--workdir", t.TempDir(), "--inner", "/bin/true"}, env)
	out := stderr()
	if code != ExitConfigInvalid {
		t.Fatalf("runServe() = %d, want %d\nstderr:\n%s", code, ExitConfigInvalid, out)
	}
	if !strings.Contains(out, "the tool cache ") {
		t.Errorf("stderr = %q, want the cache-root refusal", out)
	}
}

func TestServeRefusesCacheRootInsidePolicyWriteGrant(t *testing.T) {
	isolateHome(t)
	workdir := t.TempDir()
	// The policy, not the workdir, is what makes this layout unsafe: with
	// a nil policy the gate would allow it, so this pins that the call site
	// passes the resolved plan's policy into the gate.
	const policyGrant = "/omac-gate-test-policy-grant"
	t.Setenv("XDG_CACHE_HOME", filepath.Join(policyGrant, "cache"))

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	stageProfile(t, home, fmt.Sprintf(`{"workdir": {"access": "none"}, "filesystem": {"write": [%q]}}`, policyGrant))
	stageBuiltinLauncher(t, home)

	env, stderr := launchTestEnv(t, workdir)
	code := runServe([]string{"claude", "--inner", "/bin/true"}, env)
	out := stderr()
	if code != ExitConfigInvalid {
		t.Fatalf("runServe() = %d, want %d\nstderr:\n%s", code, ExitConfigInvalid, out)
	}
	if !strings.Contains(out, "the tool cache ") || !strings.Contains(out, policyGrant) {
		t.Errorf("stderr = %q, want the refusal naming the policy grant", out)
	}
}
