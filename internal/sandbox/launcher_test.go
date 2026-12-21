package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
)

func TestExpand_Builtin(t *testing.T) {
	lc := config.DefaultLauncherConfig()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	got, err := Expand(lc.Sandbox.Profiles["builtin"], Inputs{
		Workdir:  "/work",
		Socket:   "/tmp/omac-abc/bridge.sock",
		TCPPort:  41017,
		Mounts:   []string{"slack", "himalaya-email"},
		InnerCmd: []string{"opencode", "--model", "opus"},
		TmpDir:   "/tmp/omac-sandbox-tmp-xyz",
	})
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	want := []string{
		self, "sandbox", "run",
		"--profile", "default",
		"--allow-file", "/tmp/omac-abc/bridge.sock",
		"--read", "/tmp/omac-abc",
		"--read", "/tmp/omac-sandbox-tmp-xyz",
		"--write", "/tmp/omac-sandbox-tmp-xyz",
		"--open-port", "41017",
		"--",
		"opencode", "--model", "opus",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Expand mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

// TestExpand_Builtin_NoTmpDir asserts that when no TmpDir is configured, the
// {{tmpdir_flags}} splat vanishes entirely (no `--read ""`/`--write ""`
// with empty paths, which would hand the sandbox unusable arguments).
func TestExpand_Builtin_NoTmpDir(t *testing.T) {
	lc := config.DefaultLauncherConfig()
	got, err := Expand(lc.Sandbox.Profiles["builtin"], Inputs{
		Workdir:  "/work",
		Socket:   "/tmp/omac-abc/bridge.sock",
		TCPPort:  41017,
		InnerCmd: []string{"opencode"},
		// TmpDir intentionally empty.
	})
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	for i, a := range got {
		if a == "" {
			t.Fatalf("argv[%d] is an empty string; tmpdir flags leaked: %#v", i, got)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	want := []string{
		self, "sandbox", "run",
		"--profile", "default",
		"--allow-file", "/tmp/omac-abc/bridge.sock",
		"--read", "/tmp/omac-abc",
		"--open-port", "41017",
		"--",
		"opencode",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Expand mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

// TestExpand_CustomLauncher asserts expansion of a user-defined template
// for an external sandbox binary: named tokens expand standalone,
// splatted tokens ({{tmpdir_flags}}, {{inner_args}}) expand in place,
// and every placeholder is substituted.
func TestExpand_CustomLauncher(t *testing.T) {
	custom := config.SandboxProfile{
		Command: []string{
			"ext-sandbox", "run",
			"--allow-cwd",
			"--config", "custom.json",
			"--allow-file", "{{socket}}",
			"--read", "{{socket_dir}}",
			"{{tmpdir_flags}}",
			"--open-port", "{{tcp_port}}",
			"--",
			"{{inner_cmd}}", "{{inner_args}}",
		},
	}
	got, err := Expand(custom, Inputs{
		Workdir:  "/work",
		Socket:   "/tmp/omac-abc/bridge.sock",
		TCPPort:  41017,
		Mounts:   []string{"slack"},
		InnerCmd: []string{"opencode"},
		TmpDir:   "/tmp/omac-sandbox-tmp-xyz",
	})
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	want := []string{
		"ext-sandbox", "run",
		"--allow-cwd",
		"--config", "custom.json",
		"--allow-file", "/tmp/omac-abc/bridge.sock",
		"--read", "/tmp/omac-abc",
		"--read", "/tmp/omac-sandbox-tmp-xyz",
		"--write", "/tmp/omac-sandbox-tmp-xyz",
		"--open-port", "41017",
		"--",
		"opencode",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Expand mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

// TestExpand_NoMounts asserts that the launcher template substitution
// produces a valid argv when no skills are registered (Mounts is empty).
// This is the common case immediately after install: `omac start` should
// still bring up a sandbox so the user can iterate on inner commands
// before they decide which skills to register.
//
// Specifically, the {{per_skill_env_flags}} splat must expand to nothing
// (rather than e.g. erroring or leaving a literal token in the argv) and
// {{skills_csv}} must yield "".
func TestExpand_NoMounts(t *testing.T) {
	custom := config.SandboxProfile{
		Command: []string{"ext-sandbox", "run", "{{per_skill_env_flags}}", "{{skills_csv}}", "--", "{{inner_cmd}}"},
	}
	got, err := Expand(custom, Inputs{
		Workdir:  "/work",
		Socket:   "/tmp/omac-abc/bridge.sock",
		TCPPort:  41017,
		Mounts:   nil,
		InnerCmd: []string{"opencode"},
	})
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	// The per-skill splat vanishes entirely; the scalar {{skills_csv}}
	// expands to an empty (but present) token.
	want := []string{"ext-sandbox", "run", "", "--", "opencode"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Expand mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

func TestOmacEnvName(t *testing.T) {
	cases := map[string]string{
		"slack":          "OMAC_SLACK_BASE",
		"himalaya-email": "OMAC_HIMALAYA_EMAIL_BASE",
		"mail2":          "OMAC_MAIL2_BASE",
		"a-b_c":          "OMAC_A_B_C_BASE",
	}
	for in, want := range cases {
		if got := OmacEnvName(in); got != want {
			t.Errorf("OmacEnvName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOmacEnvValuesHaveNoTrailingSlash(t *testing.T) {
	if got, want := OmacTCPEnvValue("tng-slack", 41017), "http://127.0.0.1:41017/tng-slack"; got != want {
		t.Errorf("OmacTCPEnvValue() = %q, want %q", got, want)
	}
	if got, want := OmacEnvValue("tng-slack", "/tmp/omac/bridge.sock"), "http+unix://%2Ftmp%2Fomac%2Fbridge.sock/tng-slack"; got != want {
		t.Errorf("OmacEnvValue() = %q, want %q", got, want)
	}
}

func TestOmacEnvNameNamespaced(t *testing.T) {
	if got, want := OmacDirEnvName("a17f3c", "slack"), "OMAC_D_A17F3C_SLACK_BASE"; got != want {
		t.Errorf("OmacDirEnvName() = %q, want %q", got, want)
	}
	if got, want := OmacGlobalEnvName("weather"), "OMAC_G_WEATHER_BASE"; got != want {
		t.Errorf("OmacGlobalEnvName() = %q, want %q", got, want)
	}
}

func TestOmacTCPEnvValueNS(t *testing.T) {
	if got, want := OmacTCPEnvValueNS("a17f3c", "slack", 41017), "http://127.0.0.1:41017/a17f3c/slack"; got != want {
		t.Errorf("OmacTCPEnvValueNS(dir) = %q, want %q", got, want)
	}
	if got, want := OmacTCPEnvValueNS("__global__", "weather", 41017), "http://127.0.0.1:41017/__global__/weather"; got != want {
		t.Errorf("OmacTCPEnvValueNS(global) = %q, want %q", got, want)
	}
	if got, want := OmacTCPEnvValueNS("", "flat", 41017), "http://127.0.0.1:41017/flat"; got != want {
		t.Errorf("OmacTCPEnvValueNS(flat) = %q, want %q", got, want)
	}
}

// TestExecWithReadyPIDInSetsDirAndPWD runs real children without a shell,
// which would repair a stale PWD itself, and reads what they print.
func TestExecWithReadyPIDInSetsDirAndPWD(t *testing.T) {
	workdir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	printed, err := os.CreateTemp(t.TempDir(), "stdout-*")
	if err != nil {
		t.Fatal(err)
	}
	defer printed.Close()
	stdout := os.Stdout
	os.Stdout = printed
	ready := make(chan int, 2)
	for _, argv := range [][]string{{"/bin/pwd", "-P"}, {"/usr/bin/env"}} {
		if code, err := ExecWithReadyPIDIn(argv, map[string]string{"OMAC_TEST_EXTRA": "kept"}, workdir, func(pid int) { ready <- pid }); code != 0 || err != nil {
			os.Stdout = stdout
			t.Fatalf("%v: code %d, err %v", argv, code, err)
		}
	}
	os.Stdout = stdout
	data, err := os.ReadFile(printed.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	for _, want := range []string{workdir, "PWD=" + workdir, "OMAC_TEST_EXTRA=kept"} {
		if !slices.Contains(lines, want) {
			t.Errorf("children printed no line %q:\n%s", want, data)
		}
	}
	select {
	case pid := <-ready:
		if pid <= 0 {
			t.Errorf("onReady received pid %d", pid)
		}
	case <-time.After(time.Second):
		t.Error("onReady was not called")
	}
}
