package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
	"github.com/TNG/oh-my-agentic-coder/internal/session"
	"github.com/TNG/oh-my-agentic-coder/internal/toolcache"
)

// devnullEnv builds an Env whose streams all point at /dev/null. Suitable for
// the opts-building helpers, which never read stdin and only write diagnostics.
func devnullEnv(t *testing.T) *Env {
	t.Helper()
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open /dev/null: %v", err)
	}
	t.Cleanup(func() { null.Close() })
	return &Env{Version: "test", Workdir: "/w", Stdout: null, Stderr: null, Stdin: null}
}

func TestBuildContinueOpts(t *testing.T) {
	cases := []struct {
		name          string
		args          []string
		wantHarness   string
		wantInnerArgs []string
		wantVerbose   bool
		wantNoSandbox bool
		wantEphemeral bool
	}{
		// OpenCode gets its session flag only after runLaunch has picked the
		// session in the launch's database (see TestContinueExistingOnly).
		{"default harness", nil, "opencode", nil, false, false, false},
		{"claude token", []string{"claude"}, "claude-code", []string{"--continue"}, false, false, false},
		{"start flags preserved", []string{"--verbose", "--no-sandbox"}, "opencode", nil, true, true, false},
		{"trailing inner args preserved", []string{"--", "--model", "anthropic/x"}, "opencode", []string{"--model", "anthropic/x"}, false, false, false},
		{"claude with flags and inner", []string{"claude", "--verbose", "--", "--foo"}, "claude-code", []string{"--continue", "--foo"}, true, false, false},
		{"session id flag (-s)", []string{"-s", "ses_X"}, "opencode", nil, false, false, false},
		{"claude session id", []string{"claude", "-s", "uuid-9"}, "claude-code", []string{"--resume", "uuid-9"}, false, false, false},
		{"session id with inner args", []string{"-s", "ses_Z", "--", "--model", "x"}, "opencode", []string{"--model", "x"}, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts, code := buildContinueOpts(c.args, devnullEnv(t))
			if code != ExitOK {
				t.Fatalf("code = %d, want ExitOK", code)
			}
			if opts.harness.Name != c.wantHarness {
				t.Errorf("harness = %q, want %q", opts.harness.Name, c.wantHarness)
			}
			if !slices.Equal(opts.innerArgs, c.wantInnerArgs) {
				t.Errorf("innerArgs = %v, want %v", opts.innerArgs, c.wantInnerArgs)
			}
			if opts.verbose != c.wantVerbose {
				t.Errorf("verbose = %v, want %v", opts.verbose, c.wantVerbose)
			}
			if opts.noSandbox != c.wantNoSandbox {
				t.Errorf("noSandbox = %v, want %v", opts.noSandbox, c.wantNoSandbox)
			}
			if opts.ephemeralCache != c.wantEphemeral {
				t.Errorf("ephemeralCache = %v, want %v", opts.ephemeralCache, c.wantEphemeral)
			}
		})
	}
}

func TestParseLaunchArgsEphemeralCache(t *testing.T) {
	opts, code := parseLaunchArgs("start", []string{"--ephemeral-cache"}, devnullEnv(t))
	if code != ExitOK {
		t.Fatalf("parseLaunchArgs() code = %d, want ExitOK", code)
	}
	if !opts.ephemeralCache {
		t.Error("ephemeralCache = false, want true")
	}
}

func TestParseLaunchArgsOpenPort(t *testing.T) {
	opts, code := parseLaunchArgs("start", []string{
		"--open-port", "3000",
		"--open-port", "4173",
	}, devnullEnv(t))
	if code != ExitOK {
		t.Fatalf("parseLaunchArgs() code = %d, want ExitOK", code)
	}
	if len(opts.openPorts) != 2 || opts.openPorts[0] != 3000 || opts.openPorts[1] != 4173 {
		t.Errorf("openPorts = %v", opts.openPorts)
	}
}

func TestParseLaunchArgsRejectsBadOpenPort(t *testing.T) {
	if _, code := parseLaunchArgs("start", []string{"--open-port", "0"}, devnullEnv(t)); code == ExitOK {
		t.Error("port 0 should be rejected")
	}
	if _, code := parseLaunchArgs("start", []string{"--open-port", "nope"}, devnullEnv(t)); code == ExitOK {
		t.Error("non-integer port should be rejected")
	}
}

func TestParseLaunchArgsRejectsEphemeralWithoutSandbox(t *testing.T) {
	if _, code := parseLaunchArgs("start", []string{"--ephemeral-cache", "--no-sandbox"}, devnullEnv(t)); code == ExitOK {
		t.Error("parseLaunchArgs() succeeded with --ephemeral-cache and --no-sandbox")
	}
}

// TestParseLaunchArgsInnerFlagsNeedDashDash pins the start/serve contract after
// boolean-aware reorder: flags after a positional are omac flags, not silently
// forwarded to the harness. `--` is the documented pass-through.
func TestParseLaunchArgsInnerFlagsNeedDashDash(t *testing.T) {
	t.Run("dash-dash form forwards harness flags", func(t *testing.T) {
		opts, code := parseLaunchArgs("start", []string{"opencode", "--verbose", "--", "run", "fix it", "--model", "x"}, devnullEnv(t))
		if code != ExitOK {
			t.Fatalf("parseLaunchArgs() code = %d, want ExitOK", code)
		}
		if !opts.verbose {
			t.Error("verbose = false, want true")
		}
		want := []string{"run", "fix it", "--model", "x"}
		if !reflect.DeepEqual(opts.innerArgs, want) {
			t.Errorf("innerArgs = %v, want %v", opts.innerArgs, want)
		}
	})

	t.Run("mixed form fails and points at dash-dash", func(t *testing.T) {
		stderr, writer, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe stderr: %v", err)
		}
		t.Cleanup(func() { stderr.Close() })
		env := devnullEnv(t)
		env.Stderr = writer
		if _, code := parseLaunchArgs("start", []string{"opencode", "--verbose", "run", "fix it", "--model", "x"}, env); code == ExitOK {
			t.Fatal("parseLaunchArgs() succeeded; want unknown-flag failure")
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("close stderr writer: %v", err)
		}
		output, err := io.ReadAll(stderr)
		if err != nil {
			t.Fatalf("read stderr: %v", err)
		}
		if !strings.Contains(string(output), "pass harness flags after --") {
			t.Errorf("stderr = %q, want inner-args -- hint", output)
		}
		got := string(output)
		errAt := strings.Index(got, "flag provided but not defined")
		hintAt := strings.Index(got, "pass harness flags after --")
		usageAt := strings.Index(got, "Usage:")
		if errAt < 0 || hintAt < 0 || usageAt < 0 || !(errAt < hintAt && hintAt < usageAt) {
			t.Errorf("want error, then -- hint, then Usage; got %q", got)
		}
		if !strings.Contains(got, "Args after -- go to the harness") {
			t.Errorf("stderr = %q, want Usage to explain --", got)
		}
	})

	t.Run("bool plus positionals still forward", func(t *testing.T) {
		opts, code := parseLaunchArgs("start", []string{"opencode", "--verbose", "run", "fix it"}, devnullEnv(t))
		if code != ExitOK {
			t.Fatalf("parseLaunchArgs() code = %d, want ExitOK", code)
		}
		if !opts.verbose {
			t.Error("verbose = false, want true")
		}
		want := []string{"run", "fix it"}
		if !reflect.DeepEqual(opts.innerArgs, want) {
			t.Errorf("innerArgs = %v, want %v", opts.innerArgs, want)
		}
	})
}

func TestBuildContinueOptsPreservesEphemeralCache(t *testing.T) {
	opts, code := buildContinueOpts([]string{"--ephemeral-cache"}, devnullEnv(t))
	if code != ExitOK {
		t.Fatalf("code = %d, want ExitOK", code)
	}
	if !opts.ephemeralCache {
		t.Error("ephemeralCache = false, want true")
	}
}

func TestBuildResumeOptsPreservesEphemeralCache(t *testing.T) {
	opts, code := buildResumeOpts([]string{"--ephemeral-cache"}, devnullEnv(t))
	if code != ExitOK {
		t.Fatalf("code = %d, want ExitOK", code)
	}
	if !opts.ephemeralCache {
		t.Error("ephemeralCache = false, want true")
	}
}

func TestLaunchCachePersistentAndEphemeral(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()
	sandboxTmp := t.TempDir()

	scope, err := prepareLaunchCache(true, false, config.CacheScopeGlobal, workdir, "", sandboxTmp)
	if err != nil {
		t.Fatalf("no-sandbox cache: %v", err)
	}
	if scope != nil {
		t.Errorf("no-sandbox scope = %#v, want nil", scope)
	}

	ephemeral, err := prepareLaunchCache(false, true, config.CacheScopeGlobal, workdir, "", sandboxTmp)
	if err != nil {
		t.Fatalf("ephemeral cache: %v", err)
	}
	if ephemeral.Mode != toolcache.ModeEphemeral {
		t.Errorf("ephemeral mode = %q, want %q", ephemeral.Mode, toolcache.ModeEphemeral)
	}
	if ephemeral.Dir != filepath.Join(sandboxTmp, "cache") {
		t.Errorf("ephemeral dir = %q, want %q", ephemeral.Dir, filepath.Join(sandboxTmp, "cache"))
	}
	if _, err := os.Stat(filepath.Join(home, ".cache", "omac")); !os.IsNotExist(err) {
		t.Errorf("persistent cache root exists or stat failed: %v", err)
	}

	// Global scope resolves to the shared domain.
	shared, err := prepareLaunchCache(false, false, config.CacheScopeGlobal, workdir, "", sandboxTmp)
	if err != nil {
		t.Fatalf("shared cache: %v", err)
	}
	t.Cleanup(func() {
		if err := shared.Close(); err != nil {
			t.Errorf("close shared cache: %v", err)
		}
	})
	if shared.Domain != toolcache.DomainShared {
		t.Errorf("shared domain = %q, want %q", shared.Domain, toolcache.DomainShared)
	}

	persistent, err := prepareLaunchCache(false, false, config.CacheScopeWorkdir, workdir, "", sandboxTmp)
	if err != nil {
		t.Fatalf("persistent cache: %v", err)
	}
	t.Cleanup(func() {
		if err := persistent.Close(); err != nil {
			t.Errorf("close persistent cache: %v", err)
		}
	})
	if persistent.Domain != toolcache.DomainWorkdir {
		t.Errorf("persistent domain = %q, want %q", persistent.Domain, toolcache.DomainWorkdir)
	}
	if persistent.Mode != toolcache.ModePersistent {
		t.Errorf("persistent mode = %q, want %q", persistent.Mode, toolcache.ModePersistent)
	}
}

func TestLaunchCacheInjectsSelectedScope(t *testing.T) {
	for _, test := range []struct {
		name      string
		ephemeral bool
		mode      toolcache.Mode
	}{
		{name: "persistent", mode: toolcache.ModePersistent},
		{name: "ephemeral", ephemeral: true, mode: toolcache.ModeEphemeral},
	} {
		t.Run(test.name, func(t *testing.T) {
			capture := launchCacheCapture(t, false, test.ephemeral, true)
			cacheEnv := toolcache.Environment(capture.env["OMAC_CACHE_DIR"], test.mode)
			for _, key := range []string{"OMAC_CACHE_DIR", "OMAC_CACHE_MODE"} {
				if got := capture.env[key]; got != cacheEnv[key] {
					t.Errorf("%s = %q, want %q", key, got, cacheEnv[key])
				}
			}
			assertCacheScopeAllowed(t, capture.args, cacheEnv["OMAC_CACHE_DIR"])

			line := fmt.Sprintf("[verbose] cache mode=%s path=%s", test.mode, cacheEnv["OMAC_CACHE_DIR"])
			if strings.Count(capture.stderr, line) != 1 {
				t.Errorf("verbose cache line count = %d, want 1\nstderr:\n%s", strings.Count(capture.stderr, line), capture.stderr)
			}

			if test.ephemeral {
				if _, err := os.Stat(filepath.Join(capture.home, ".cache", "omac")); !os.IsNotExist(err) {
					t.Errorf("persistent cache root exists or stat failed: %v", err)
				}
				return
			}
			cleared, err := toolcache.ClearWorkdir(capture.workdir)
			if err != nil {
				t.Fatalf("clear workdir cache: %v", err)
			}
			if cleared.Status != toolcache.ClearRemoved {
				t.Errorf("clear status = %q, want %q (launch should close the scope)", cleared.Status, toolcache.ClearRemoved)
			}
		})
	}
}

func TestLaunchCachePersistentSetupFailureHasRecoveryHint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	workdir := t.TempDir()
	// The blocked root must sit outside the sandbox's writable trees, or
	// the cache-root gate stops the launch with a different error before
	// the persistent setup this test exercises.
	cacheHome := outsideBaselineCacheHome(t)
	if err := os.MkdirAll(cacheHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheHome, "omac"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}

	env, stderr := launchTestEnv(t, workdir)
	harness, ok := config.LookupHarness("claude")
	if !ok {
		t.Fatal("claude harness missing")
	}
	code := runLaunch(env, launchOpts{label: "start", harness: harness, innerCmdOverride: "/bin/true"})
	if code != ExitIOError {
		t.Fatalf("code = %d, want ExitIOError", code)
	}
	if output := stderr(); !strings.Contains(output, "retry with --ephemeral-cache to bypass persistent cache setup") {
		t.Errorf("stderr missing recovery hint:\n%s", output)
	}
}

func TestLaunchCacheOmitsVerboseOutputWithoutVerbose(t *testing.T) {
	capture := launchCacheCapture(t, false, false, false)
	if strings.Contains(capture.stderr, "[verbose] cache mode=") {
		t.Errorf("non-verbose launch reported cache mode:\n%s", capture.stderr)
	}
}

// An external launcher keeps the host's data: the launch creates and grants
// OpenCode's and OpenTUI's folders in the data base, not the base itself.
func TestLaunchOpenCodeCreatesAndGrantsRuntimeDirs(t *testing.T) {
	capture := launchCacheCaptureForHarness(t, "opencode", false, false, false)
	base := pathutil.Canonical(filepath.Join(capture.home, ".local", "share"))
	grants := allowGrants(capture.args)
	for _, name := range []string{"opencode", "opentui"} {
		dir := filepath.Join(base, name)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Errorf("%s was not created private before start: info=%v err=%v", dir, info, err)
		}
		if !slices.Contains(grants, dir) {
			t.Errorf("start argv missing read/write grant on %s: %v", dir, capture.args)
		}
	}
	if slices.Contains(grants, base) {
		t.Errorf("start granted the whole data base %s: %v", base, capture.args)
	}
}

// allowGrants returns the --allow values of a sandbox argv.
func allowGrants(args []string) []string {
	var grants []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--allow" {
			grants = append(grants, args[i+1])
		}
	}
	return grants
}

// A redirect at a not-yet-existing home must be created before grant
// resolution, or its read+write grant is dropped.
func TestLaunchCreatesRedirectedConfigHome(t *testing.T) {
	// The target deliberately does not exist yet; it sits outside the
	// helper's faked $HOME, whose path the helper picks itself.
	base := t.TempDir()
	redirected := filepath.Join(base, ".work-claude")
	t.Setenv("CLAUDE_CONFIG_DIR", redirected)

	capture := launchCacheCaptureForHarness(t, "claude", false, false, false)
	if info, err := os.Stat(redirected); err != nil || !info.IsDir() {
		t.Fatalf("redirected config home was not created before start: info=%v err=%v", info, err)
	}

	for i := 0; i+1 < len(capture.args); i++ {
		if capture.args[i] == "--allow" && capture.args[i+1] == redirected {
			return
		}
	}
	t.Fatalf("start argv missing redirected config home grant: %v", capture.args)
}

func TestLaunchCacheNoSandboxPreservesHostEnvironment(t *testing.T) {
	capture := launchCacheCapture(t, true, false, false)
	for key, want := range capture.hostEnv {
		if got := capture.env[key]; got != want {
			t.Errorf("%s = %q, want host value %q", key, got, want)
		}
	}
	for i, arg := range capture.args {
		if arg == "--allow" {
			t.Errorf("argv contains --allow at index %d: %v", i, capture.args)
		}
	}
	if _, err := os.Stat(filepath.Join(capture.home, ".cache", "omac")); !os.IsNotExist(err) {
		t.Errorf("cache root exists or stat failed: %v", err)
	}
	if strings.Contains(capture.stderr, "[verbose] cache mode=") {
		t.Errorf("non-verbose launch reported cache mode:\n%s", capture.stderr)
	}
}

type cacheCapture struct {
	args    []string
	env     map[string]string
	hostEnv map[string]string
	home    string
	workdir string
	stderr  string
}

func launchCacheCapture(t *testing.T, noSandbox, ephemeral, verbose bool) cacheCapture {
	return launchCacheCaptureForHarness(t, "claude", noSandbox, ephemeral, verbose)
}

func launchCacheCaptureForHarness(t *testing.T, harnessName string, noSandbox, ephemeral, verbose bool) cacheCapture {
	t.Helper()
	shortTmp := shortTmpDir(t)
	// Keep the runtime dir under shortTmp so the bridge socket path stays
	// short enough for the kernel's Unix socket limit (104/108 bytes).
	t.Setenv("XDG_RUNTIME_DIR", shortTmp)
	// The cache-home markers need their own base under /tmp: shortTmp is
	// also TMPDIR here, and the darwin baseline grants $TMPDIR writable,
	// so a cache root staged below it makes the launch's cache-root gate
	// refuse the start. t.TempDir() is no alternative on macOS (it sits
	// under /var/folders, also a baseline write). /tmp itself is outside
	// every platform baseline's write trees — the same reason the e2e
	// suite stages its homes there (see e2eShortBase).
	markerBase, err := os.MkdirTemp("/tmp", "omac-cli-cache-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(markerBase) })
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", "")
	hostEnv := make(map[string]string)
	for key := range toolcache.Environment("ignored", toolcache.ModePersistent) {
		marker := "host-" + key
		if harnessName == "opencode" {
			marker = key
		}
		// Every marker is an absolute path: omac's own cache setup reads
		// XDG_CACHE_HOME from this environment and refuses relative values.
		value := filepath.Join(markerBase, marker)
		t.Setenv(key, value)
		hostEnv[key] = value
	}

	workdir := t.TempDir()
	argsPath := filepath.Join(t.TempDir(), "args")
	envPath := filepath.Join(t.TempDir(), "env")
	t.Setenv("OMAC_TEST_ARGS", argsPath)
	t.Setenv("OMAC_TEST_ENV", envPath)
	capturePath := filepath.Join(t.TempDir(), "capture")
	if err := os.WriteFile(capturePath, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$OMAC_TEST_ARGS\"\nenv > \"$OMAC_TEST_ENV\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !noSandbox {
		// Sandbox profiles are trusted only from the global config; write there.
		configPath := filepath.Join(home, ".config", "omac", "config.yaml")
		if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
			t.Fatal(err)
		}
		configText := fmt.Sprintf("sandbox:\n  default_profile: capture\n  profiles:\n    capture:\n      command: [%q, %q, %q, %q]\n", capturePath, "--", "{{inner_cmd}}", "{{inner_args}}")
		if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	env, stderr := launchTestEnv(t, workdir)
	harness, ok := config.LookupHarness(harnessName)
	if !ok {
		t.Fatalf("%s harness missing", harnessName)
	}
	inner := "/bin/true"
	if noSandbox {
		inner = capturePath
	}
	code := runLaunch(env, launchOpts{
		label:            "start",
		harness:          harness,
		innerCmdOverride: inner,
		noSandbox:        noSandbox,
		ephemeralCache:   ephemeral,
		verbose:          verbose,
	})
	if code != ExitOK {
		t.Fatalf("runLaunch() = %d, want ExitOK\nstderr:\n%s", code, stderr())
	}

	args, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("read captured args: %v", err)
	}
	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read captured environment: %v", err)
	}
	return cacheCapture{
		args:    strings.Fields(string(args)),
		env:     parseEnvironment(string(envData)),
		hostEnv: hostEnv,
		home:    home,
		workdir: workdir,
		stderr:  stderr(),
	}
}

func launchTestEnv(t *testing.T, workdir string) (*Env, func() string) {
	t.Helper()
	stdout, err := os.CreateTemp(t.TempDir(), "stdout-*")
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.CreateTemp(t.TempDir(), "stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdout.Close()
		stderr.Close()
		stdin.Close()
	})
	return &Env{Version: "test", Workdir: workdir, Stdout: stdout, Stderr: stderr, Stdin: stdin}, func() string {
		t.Helper()
		if err := stderr.Sync(); err != nil {
			t.Fatal(err)
		}
		contents, err := os.ReadFile(stderr.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(contents)
	}
}

func parseEnvironment(data string) map[string]string {
	env := map[string]string{}
	for _, line := range strings.Split(data, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			env[key] = value
		}
	}
	return env
}

func assertCacheScopeAllowed(t *testing.T, args []string, want string) {
	t.Helper()
	count := 0
	for i, arg := range args {
		if arg == "--allow" && i+1 < len(args) {
			if args[i+1] == want {
				count++
			}
			if args[i+1] == filepath.Dir(want) {
				t.Errorf("argv grants cache root %q instead of only the selected scope: %v", filepath.Dir(want), args)
			}
		}
	}
	if count != 1 {
		t.Errorf("selected scope %q appears in --allow %d times, want 1: %v", want, count, args)
	}
}

func TestBuildResumeInnerArgs(t *testing.T) {
	oc, _ := config.LookupHarness("opencode")
	cc, _ := config.LookupHarness("claude-code")

	if got := buildResumeInnerArgs(oc.Session, "ses_X", nil); !reflect.DeepEqual(got, []string{"--session", "ses_X"}) {
		t.Errorf("opencode resume args = %v, want [--session ses_X]", got)
	}
	if got := buildResumeInnerArgs(cc.Session, "uuid-1", nil); !reflect.DeepEqual(got, []string{"--resume", "uuid-1"}) {
		t.Errorf("claude resume args = %v, want [--resume uuid-1]", got)
	}
	// User-supplied inner args follow the resume flag.
	if got := buildResumeInnerArgs(oc.Session, "ses_X", []string{"--model", "y"}); !reflect.DeepEqual(got, []string{"--session", "ses_X", "--model", "y"}) {
		t.Errorf("resume args with user inner = %v", got)
	}
}

func TestParseSelection(t *testing.T) {
	cases := []struct {
		line    string
		n       int
		wantIdx int
		wantOK  bool
	}{
		{"1", 3, 0, true},
		{"3", 3, 2, true},
		{"  2 ", 3, 1, true},
		{"", 3, 0, false},   // cancel
		{"0", 3, 0, false},  // out of range low
		{"4", 3, 0, false},  // out of range high
		{"x", 3, 0, false},  // non-numeric
		{"-1", 3, 0, false}, // negative
	}
	for _, c := range cases {
		idx, ok := parseSelection(c.line, c.n)
		if idx != c.wantIdx || ok != c.wantOK {
			t.Errorf("parseSelection(%q, %d) = (%d,%v), want (%d,%v)", c.line, c.n, idx, ok, c.wantIdx, c.wantOK)
		}
	}
}

func TestPickSessionNonTTY(t *testing.T) {
	// Stdin from a pipe is not a TTY, so pickSession must print the list and
	// return false without blocking on input.
	r, _, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	null, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	defer null.Close()
	env := &Env{Version: "test", Workdir: "/w", Stdout: null, Stderr: null, Stdin: r}

	sessions := []session.Session{{ID: "a", Title: "first"}, {ID: "b", Title: "second"}}
	if _, ok := pickSession(env, "opencode", sessions); ok {
		t.Error("non-TTY stdin should not yield a selection")
	}
}

func TestRelativeTime(t *testing.T) {
	if got := relativeTime(time.Time{}); got != "unknown" {
		t.Errorf("zero time = %q, want unknown", got)
	}
	if got := relativeTime(time.Now().Add(-2 * time.Hour)); got != "2h ago" {
		t.Errorf("2h ago = %q", got)
	}
	if got := relativeTime(time.Now().Add(-49 * time.Hour)); got != "2d ago" {
		t.Errorf("2d ago = %q", got)
	}
}

func TestContinueHintToken(t *testing.T) {
	oc, _ := config.LookupHarness("opencode")
	cc, _ := config.LookupHarness("claude-code")
	if got := continueHintToken(oc); got != "" {
		t.Errorf("opencode token = %q, want empty (default harness)", got)
	}
	if got := continueHintToken(cc); got != " claude" {
		t.Errorf("claude token = %q, want \" claude\" (first alias)", got)
	}
}

func TestHintSessionID(t *testing.T) {
	seen := func(ids ...string) map[string]struct{} {
		m := map[string]struct{}{}
		for _, id := range ids {
			m[id] = struct{}{}
		}
		return m
	}
	cases := []struct {
		name      string
		sessions  []session.Session
		resumedID string
		prior     map[string]struct{}
		wantID    string
		wantOK    bool
	}{
		{name: "empty", wantID: "", wantOK: false},
		{name: "leading-empty-id", sessions: []session.Session{{ID: ""}}, wantID: "", wantOK: false},
		{
			// No prior snapshot and no resume: fall back to newest (index 0).
			name:     "fresh-no-prior-picks-newest",
			sessions: []session.Session{{ID: "ses_new"}, {ID: "ses_old"}},
			wantID:   "ses_new",
			wantOK:   true,
		},
		{
			// #141: the newest session is a sibling that existed before launch;
			// advertise the session this run created (absent from prior),
			// even though it is not index 0.
			name:     "skips-sibling-picks-new-session",
			sessions: []session.Session{{ID: "ses_sibling"}, {ID: "ses_ours"}, {ID: "ses_old"}},
			prior:    seen("ses_sibling", "ses_old"),
			wantID:   "ses_ours",
			wantOK:   true,
		},
		{
			// Every session predates launch (bare continue reused a session, or
			// the harness persisted nothing new): fall back to newest.
			name:     "all-known-falls-back-to-newest",
			sessions: []session.Session{{ID: "ses_a"}, {ID: "ses_b"}},
			prior:    seen("ses_a", "ses_b"),
			wantID:   "ses_a",
			wantOK:   true,
		},
		{
			// A known resume id wins outright — the list and snapshot are moot.
			name:      "resumed-id-wins",
			sessions:  []session.Session{{ID: "ses_sibling"}},
			resumedID: "ses_resumed",
			prior:     seen("ses_sibling"),
			wantID:    "ses_resumed",
			wantOK:    true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, ok := hintSessionID(tc.sessions, tc.resumedID, tc.prior)
			if id != tc.wantID || ok != tc.wantOK {
				t.Errorf("hintSessionID = (%q, %v), want (%q, %v)", id, ok, tc.wantID, tc.wantOK)
			}
		})
	}
}

// encodeClaudeProjectDir mirrors Claude Code's project-dir naming (every
// non-alphanumeric rune → '-'). Duplicated here as test scaffolding so the
// integrated hint test can place fixtures where the session package looks.
func encodeClaudeProjectDir(path string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return '-'
	}, path)
}

func writeClaudeSessionFile(t *testing.T, home, workdir, id, ts string) {
	t.Helper()
	dir := filepath.Join(home, "projects", encodeClaudeProjectDir(workdir))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf(`{"type":"user","cwd":%q,"timestamp":%q,"message":{"content":"hi"}}`, workdir, ts)
	if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestContinueHintSkipsSiblingSession reproduces #141 end-to-end against a real
// on-disk Claude session store (the harness-agnostic snapshot path): a sibling
// session is active in the workdir when our run starts and stays the
// most-recently-updated row, yet the hint must advertise the session this run
// created — not the sibling.
func TestContinueHintSkipsSiblingSession(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	h, ok := config.LookupHarness("claude-code")
	if !ok {
		t.Fatal("claude-code harness not registered")
	}
	const wd = "/home/u/proj"

	// A sibling session already exists before our run — captured in the snapshot.
	writeClaudeSessionFile(t, home, wd, "sibling-0000", "2026-01-01T10:00:00Z")
	prior := session.KnownIDs(h, wd)

	// Our run creates a new session; the sibling is then touched again, so it
	// remains the newest row when the hint is computed at exit.
	writeClaudeSessionFile(t, home, wd, "ours-1111", "2026-01-01T10:01:00Z")
	writeClaudeSessionFile(t, home, wd, "sibling-0000", "2026-01-01T10:02:00Z")

	sessions, err := session.List(h, wd)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(sessions) == 0 || sessions[0].ID != "sibling-0000" {
		t.Fatalf("precondition: newest row should be the sibling, got %+v", sessions)
	}
	id, ok := hintSessionID(sessions, "", prior)
	if !ok || id != "ours-1111" {
		t.Errorf("hint = (%q, %v), want (\"ours-1111\", true) — sibling must be skipped", id, ok)
	}
}

// TestNativeLaunchWorkdir starts omac in folder B with --workdir naming a
// symlink to folder A and expects the same launch as one started in A: the
// native launcher runs in A with PWD=A, the tool-cache check anchors the
// profile's relative grant at A, and the host's grant and .env scan
// resolvers anchor relative entries at their workdir, not at B.
func TestNativeLaunchWorkdir(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", shortTmpDir(t))
	isolateHome(t)
	t.Setenv("XDG_DATA_HOME", "")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	// A sits directly in /tmp: on macOS TMPDIR and t.TempDir are baseline
	// write trees, where every cache root is refused whatever A's grants are.
	a := physicalPath(t, mkdirTempIn(t, "/tmp", "omac-cli-wd-a-"))
	b := physicalPath(t, t.TempDir())
	alias := filepath.Join(t.TempDir(), "alias-of-a")
	if err := os.Symlink(a, alias); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{a, b} {
		if err := os.Mkdir(filepath.Join(dir, "rel-allow"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stageProfile(t, home, `{"workdir": {"access": "read"}, "filesystem": {"allow": ["rel-allow"], "deny": ["rel-deny/secret"]}, "environment": {"allow_vars": ["OMAC_*"]}}`)
	stageBuiltinLauncher(t, home)
	policy, _, err := sandboxprofile.Resolve("default")
	if err != nil {
		t.Fatal(err)
	}
	cacheOutside := outsideBaselineCacheHome(t)
	captured := t.TempDir()
	t.Setenv("OMAC_TEST_ARGS", filepath.Join(captured, "args"))
	t.Setenv("OMAC_TEST_ENV", filepath.Join(captured, "env"))
	t.Setenv("OMAC_TEST_CWD", filepath.Join(captured, "cwd"))

	clearCapture := func(t *testing.T) {
		t.Helper()
		for _, name := range []string{"args", "env", "cwd"} {
			if err := os.RemoveAll(filepath.Join(captured, name)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// observe returns the launcher's working directory and PWD, the exit
	// code of the same launch with the cache root inside A's relative
	// grant, and the relative entries of ResolveGrants and ScanProtected
	// for workdir A, called from the same folder as the launch.
	observe := func(t *testing.T, from string, args ...string) []string {
		t.Helper()
		clearCapture(t)
		t.Setenv("XDG_CACHE_HOME", cacheOutside)
		if code, out := runOmacFrom(t, from, args...); code != ExitOK {
			t.Fatalf("omac %v from %s = %d, want %d\n%s", args, from, code, ExitOK, out)
		}
		cwd, err := os.ReadFile(filepath.Join(captured, "cwd"))
		if err != nil {
			t.Fatal(err)
		}
		envData, err := os.ReadFile(filepath.Join(captured, "env"))
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CACHE_HOME", filepath.Join(a, "rel-allow", "cache"))
		cacheCode, _ := runOmacFrom(t, from, args...)
		grants, err := sandboxrun.ResolveGrants(policy, a, nil)
		if err != nil {
			t.Fatal(err)
		}
		scan, err := sandboxrun.ScanProtected(policy, a, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		return []string{string(cwd), parseEnvironment(string(envData))["PWD"], fmt.Sprint(cacheCode),
			relativeEntries(grants.AllowPaths), relativeEntries(grants.ProtectedPaths), relativeEntries(scan.Matches)}
	}

	for name, launch := range map[string][]string{
		"terminal": {"start", "claude", "--inner", "/bin/true"},
		"continue": {"continue", "claude", "--inner", "/bin/true"},
		"desktop":  {"serve", "opencode", "--for-opencode-desktop", "--inner", "/bin/true"},
		"serve":    {"serve", "claude", "--inner", "/bin/true"},
	} {
		t.Run(name, func(t *testing.T) {
			fromB := observe(t, b, append([]string{"--workdir", alias}, launch...)...)
			direct := observe(t, a, launch...)
			cwd, pwd := fromB[0], fromB[1]
			if cwd != a || pwd != a || !slices.Equal(fromB, direct) {
				t.Fatal(cwd, pwd, fromB, direct)
			}
		})
	}

	t.Run("serve --workdir only pre-activates", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", cacheOutside)
		clearCapture(t)
		preActivated := physicalPath(t, t.TempDir())
		if code, out := runOmacFrom(t, b, "--workdir", alias, "serve", "claude", "--workdir", preActivated, "--inner", "/bin/true"); code != ExitOK {
			t.Fatalf("omac serve = %d, want %d\n%s", code, ExitOK, out)
		}
		if cwd, err := os.ReadFile(filepath.Join(captured, "cwd")); err != nil || string(cwd) != a {
			t.Fatalf("launcher ran in %q (%v), want %s", cwd, err, a)
		}
	})

	t.Run("an unresolvable workdir stops the launch", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", cacheOutside)
		clearCapture(t)
		missing := filepath.Join(b, "missing")
		// Without --ephemeral-cache the persistent cache setup also rejects
		// the missing folder, so this subtest would pass without the
		// up-front refusal.
		for _, command := range []string{"start", "serve"} {
			code, out := runOmacFrom(t, b, "--workdir", missing, command, "claude", "--ephemeral-cache", "--inner", "/bin/true")
			if code == ExitOK || !strings.Contains(out, missing) {
				t.Fatalf("omac %s in %s = %d, want a refusal naming it\n%s", command, missing, code, out)
			}
			if _, err := os.Stat(filepath.Join(captured, "cwd")); !os.IsNotExist(err) {
				t.Fatalf("the launcher ran although the workdir is missing (%v)", err)
			}
		}
	})
}

// runOmacFrom runs the omac entry point with args as if typed in dir, and
// returns its exit code and everything it printed.
func runOmacFrom(t *testing.T, dir string, args ...string) (int, string) {
	t.Helper()
	t.Chdir(dir)
	out, err := os.CreateTemp(t.TempDir(), "out-*")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, out
	code := Run(args, "test")
	os.Stdout, os.Stderr = stdout, stderr
	printed, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, string(printed)
}

func mkdirTempIn(t *testing.T, parent, pattern string) string {
	t.Helper()
	dir, err := os.MkdirTemp(parent, pattern)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func physicalPath(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// relativeEntries joins the paths that stem from the profile's relative
// "rel-" entries.
func relativeEntries(paths []string) string {
	var out []string
	for _, p := range paths {
		if strings.Contains(p, "rel-") {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}
