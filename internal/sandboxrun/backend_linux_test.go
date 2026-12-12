//go:build linux

package sandboxrun

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestResolveInnerBinaryDirs(t *testing.T) {
	// Empty / blank argv resolves to nothing.
	if got := resolveInnerBinaryDirs(nil); got != nil {
		t.Errorf("nil argv = %v, want nil", got)
	}
	if got := resolveInnerBinaryDirs([]string{""}); got != nil {
		t.Errorf("blank argv[0] = %v, want nil", got)
	}

	// A name not on PATH resolves to nothing rather than guessing.
	if got := resolveInnerBinaryDirs([]string{"definitely-not-a-real-binary-xyz"}); got != nil {
		t.Errorf("missing binary = %v, want nil", got)
	}

	// A shim whose symlink target lives in a different tree, with the
	// real file renamed (mimicking bun: ~/.bun/bin/opencode ->
	// ~/.bun/install/.../bin/opencode.exe). BOTH the shim dir (on PATH,
	// needed by stage2's own LookPath) and the resolved real dir must be
	// granted.
	root := t.TempDir()
	realDir := filepath.Join(root, "install", "opencode-ai", "bin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(realDir, "opencode.exe")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shimDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(shimDir, "opencode")
	if err := os.Symlink(realBin, shim); err != nil {
		t.Fatal(err)
	}

	// The test binary is a #!/bin/sh script, so shebang detection
	// resolves "/bin/sh" (absolute path from shebang) and grants
	// its dir + symlink-resolved dir. Compute the expected interpreter
	// dirs the same way the function does.
	interpDirs := resolveInterpreterDirs("/bin/sh")

	wantBoth := append([]string{shimDir, realDir}, interpDirs...)

	// Resolve via an absolute path to the shim (uses host PATH for sh).
	if got := resolveInnerBinaryDirs([]string{shim}); !reflect.DeepEqual(got, wantBoth) {
		t.Errorf("symlinked binary dirs = %v, want %v", got, wantBoth)
	}

	// Resolve via PATH lookup (the `which opencode` case). After
	// t.Setenv PATH=shimDir, the shebang #!/bin/sh is an absolute
	// path so the interpreter is still found via os.Stat, not PATH.
	t.Setenv("PATH", shimDir)
	wantPath := append([]string{shimDir, realDir}, interpDirs...)
	if got := resolveInnerBinaryDirs([]string{"opencode"}); !reflect.DeepEqual(got, wantPath) {
		t.Errorf("PATH-resolved binary dirs = %v, want %v", got, wantPath)
	}

	// A non-symlinked binary yields a single dir + interpreter dirs.
	plainDir := filepath.Join(root, "plain")
	if err := os.MkdirAll(plainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plainBin := filepath.Join(plainDir, "tool")
	if err := os.WriteFile(plainBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantPlain := append([]string{plainDir}, interpDirs...)
	if got := resolveInnerBinaryDirs([]string{plainBin}); !reflect.DeepEqual(got, wantPlain) {
		t.Errorf("plain binary dirs = %v, want %v", got, wantPlain)
	}

	// An `env NAME=VALUE ... <cmd>` wrapper (as a sandbox profile may use to
	// set NPM_CONFIG_* before launch) must not hide the harness: the wrapped
	// command's dirs must still be granted, or a bun/npm-installed opencode
	// fails to exec inside the sandbox. Grant the shim via PATH lookup.
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+"/usr/bin:/bin")
	got := resolveInnerBinaryDirs([]string{"env", "FOO=bar", "BAR=baz", "opencode"})
	for _, want := range []string{shimDir, realDir} {
		if !slices.Contains(got, want) {
			t.Errorf("env-wrapped dirs = %v, missing wrapped-command dir %q", got, want)
		}
	}
}

// TestBuildChildArgvGrantsEnvWrappedHarnessDir is the end-to-end wiring
// guard: it proves the env-unwrapped harness directory reaches the actual
// bwrap --ro-bind mounts, not just resolveInnerBinaryDirs in isolation.
// Regression target: a profile that wraps the inner command in
// `env NAME=VALUE ... <harness>` (tng-default) must still mount the
// harness's own directory, or a bun/npm-installed harness fails to exec.
func TestBuildChildArgvGrantsEnvWrappedHarnessDir(t *testing.T) {
	requireBwrap(t)

	// Shim in one dir, symlink target ("harness") in a different subtree,
	// mirroring bun (~/.bun/bin/opencode -> …/opencode-ai/bin/opencode.exe).
	root := t.TempDir()
	realDir := filepath.Join(root, "pkg", "bin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(realDir, "harness.real")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shimDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(shimDir, "harness")
	if err := os.Symlink(realBin, shim); err != nil {
		t.Fatal(err)
	}

	// ModeOpen + env-only enforcement keeps BuildChildArgv off the Landlock
	// ABI gate so the test runs on any kernel with a functional bwrap.
	g := &Grants{
		Workdir:     root,
		NetworkMode: sandboxprofile.ModeOpen,
		Enforcement: sandboxprofile.EnforceEnvOnly,
	}
	argv, err := BuildChildArgv(g, []string{"env", "FOO=bar", "BAR=baz", shim})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	for _, dir := range []string{shimDir, realDir} {
		if !strings.Contains(joined, "--ro-bind "+dir+" "+dir) {
			t.Errorf("bwrap argv missing --ro-bind for env-wrapped harness dir %q\nargv: %s", dir, joined)
		}
	}
}

// TestBuildChildArgvKeepsSymlinkArgv0Unresolved pins the argv stage2
// execs: the PATH-entry path, never the symlink target. Exec'ing the
// target runs multi-call binaries under the wrong name (NixOS's
// /usr/bin/env is a link into one coreutils binary) and bypasses profile
// denies; see absoluteInnerArgv and lookPathAbs. The bare-name and
// env-wrapper forms are covered platform-neutrally in
// resolve_binary_argv_test.go.
func TestBuildChildArgvKeepsSymlinkArgv0Unresolved(t *testing.T) {
	requireBwrap(t)

	dir := t.TempDir()
	writeExecutable(t, dir, "harness.real")
	link := filepath.Join(dir, "harness")
	if err := os.Symlink("harness.real", link); err != nil {
		t.Fatal(err)
	}

	// ModeOpen + env-only enforcement keeps BuildChildArgv off the
	// Landlock ABI gate so the test runs on any kernel with bwrap.
	g := &Grants{
		Workdir:     dir,
		NetworkMode: sandboxprofile.ModeOpen,
		Enforcement: sandboxprofile.EnforceEnvOnly,
	}
	argv, err := BuildChildArgv(g, []string{link, "arg"})
	if err != nil {
		t.Fatal(err)
	}
	// The inner argv follows the last "--": bwrap's own separator and
	// the stage2 flags come before it, the fixed inner argv contains no
	// "--" of its own.
	sep := -1
	for i := len(argv) - 1; i >= 0; i-- {
		if argv[i] == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		t.Fatalf("no inner-argv separator in %v", argv)
	}
	got := append([]string{}, argv[sep+1:]...)
	want := []string{link, "arg"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("inner argv = %v, want %v (the symlink path, not its target)", got, want)
	}
}

func TestUnwrapEnv(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"no wrapper", []string{"opencode", "--version"}, []string{"opencode", "--version"}},
		{"env + assignments", []string{"env", "A=1", "B=2", "opencode", "-x"}, []string{"opencode", "-x"}},
		{"env no assignments", []string{"env", "opencode"}, []string{"opencode"}},
		{"absolute env path", []string{"/usr/bin/env", "A=1", "claude"}, []string{"claude"}},
		{"nested env", []string{"env", "A=1", "env", "B=2", "codex"}, []string{"codex"}},
		{"env flag left in place", []string{"env", "-i", "opencode"}, []string{"-i", "opencode"}},
		{"bare env", []string{"env"}, []string{"env"}},
		{"empty", nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := UnwrapEnv(tc.in); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("UnwrapEnv(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestFormatUsernsDiagnosis(t *testing.T) {
	bwrapErr := errors.New("exit status 1")
	const bwrapMsg = "bwrap: setting up uid map: Permission denied"

	tests := []struct {
		name     string
		state    usernsState
		wantSubs []string // all must appear
		notSubs  []string // none may appear
	}{
		{
			name: "ubuntu apparmor restriction enabled",
			state: usernsState{
				runErr: bwrapErr, firstOutLine: bwrapMsg,
				apparmor: 1, apparmorKnown: true,
			},
			wantSubs: []string{
				bwrapMsg,
				"AppArmor is restricting unprivileged user namespaces",
				"kernel.apparmor_restrict_unprivileged_userns=1",
				"/etc/apparmor.d/bwrap",
				"    /usr/bin/bwrap flags=(unconfined) {\n      userns,\n    }\n",
				"apparmor_parser -r /etc/apparmor.d/bwrap",
				"sysctl -w kernel.apparmor_restrict_unprivileged_userns=0",
			},
			notSubs: []string{"unprivileged_userns_clone"},
		},
		{
			name: "ubuntu 26.04 ships a profile, omac's from 24.04 conflicts",
			state: usernsState{
				runErr: bwrapErr, firstOutLine: bwrapMsg,
				apparmor: 1, apparmorKnown: true,
				ubuntuProfile: true, omacProfile: true,
			},
			wantSubs: []string{
				bwrapMsg,
				"two AppArmor profiles claim /usr/bin/bwrap",
				"/etc/apparmor.d/bwrap-userns-restrict",
				"sudo apparmor_parser -R /etc/apparmor.d/bwrap && sudo rm /etc/apparmor.d/bwrap",
			},
			notSubs: []string{"Create /etc/apparmor.d/bwrap", "Fix B"},
		},
		{
			name: "ubuntu 26.04 profile alone never gets advice to add omac's",
			state: usernsState{
				runErr: bwrapErr, firstOutLine: bwrapMsg,
				apparmor: 1, apparmorKnown: true,
				ubuntuProfile: true,
			},
			wantSubs: []string{"unprivileged user namespaces are unavailable here"},
			notSubs:  []string{"two AppArmor profiles", "Create /etc/apparmor.d/bwrap", "Fix B"},
		},
		{
			name: "apparmor knob present but disabled -> generic",
			state: usernsState{
				runErr: bwrapErr, firstOutLine: bwrapMsg,
				apparmor: 0, apparmorKnown: true,
			},
			wantSubs: []string{"unprivileged user namespaces are unavailable here"},
			notSubs:  []string{"Fix A", "unprivileged_userns_clone=0"},
		},
		{
			name: "all-or-nothing clone switch off",
			state: usernsState{
				runErr: bwrapErr, firstOutLine: bwrapMsg,
				clone: 0, cloneKnown: true,
			},
			wantSubs: []string{
				"disabled system-wide",
				"kernel.unprivileged_userns_clone=0",
				"sysctl -w kernel.unprivileged_userns_clone=1",
			},
			notSubs: []string{"AppArmor is restricting"},
		},
		{
			name: "apparmor takes precedence over clone",
			state: usernsState{
				runErr: bwrapErr, firstOutLine: bwrapMsg,
				apparmor: 1, apparmorKnown: true,
				clone: 0, cloneKnown: true,
			},
			wantSubs: []string{"AppArmor is restricting unprivileged user namespaces"},
			notSubs:  []string{"disabled system-wide"},
		},
		{
			name: "no known knobs -> generic hint",
			state: usernsState{
				runErr: bwrapErr, firstOutLine: bwrapMsg,
			},
			wantSubs: []string{
				"unprivileged user namespaces are unavailable here",
				"cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns",
			},
			notSubs: []string{"Fix A", "Fix B"},
		},
		{
			name: "empty bwrap output omits the dash separator",
			state: usernsState{
				runErr: bwrapErr, firstOutLine: "",
			},
			wantSubs: []string{"bwrap is installed but not functional (unprivileged user namespaces blocked?): exit status 1"},
			notSubs:  []string{" — "},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := formatUsernsDiagnosis(tc.state)
			for _, want := range tc.wantSubs {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q in:\n%s", want, got)
				}
			}
			for _, bad := range tc.notSubs {
				if strings.Contains(got, bad) {
					t.Errorf("unexpected %q in:\n%s", bad, got)
				}
			}
		})
	}
}

// TestQuickStartShowsTheDiagnosisCommands keeps the AppArmor setup in the
// quick start and the commands the bwrap diagnosis prints in step, so a
// change to one fails until the other follows.
func TestQuickStartShowsTheDiagnosisCommands(t *testing.T) {
	data, err := os.ReadFile("../../docs/getting-started/quick-start.md")
	if err != nil {
		t.Fatal(err)
	}
	// The quick start nests its commands in a list, so compare without
	// leading spaces.
	unindent := func(text string) string {
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			lines[i] = strings.TrimLeft(line, " ")
		}
		return strings.Join(lines, "\n")
	}
	// A checkout on Windows, as in the WSL2 CI job, has CRLF line endings.
	doc := unindent(strings.ReplaceAll(string(data), "\r\n", "\n"))
	for _, want := range []string{omacBwrapProfileText, removeOmacBwrapProfileCmd, ubuntuBwrapProfile} {
		if !strings.Contains(doc, unindent(want)) {
			t.Errorf("docs/getting-started/quick-start.md does not show %q", want)
		}
	}
}
