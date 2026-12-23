package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandbox"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
)

// stubPrivateTemp makes the launch commands get a pair below test folders
// on every system, and counts how often they ask for one.
func stubPrivateTemp(t *testing.T) (calls *int, last *privatetmp.Dirs) {
	t.Helper()
	calls, last = new(int), new(privatetmp.Dirs)
	tempRoot, cacheRoot := t.TempDir(), t.TempDir()
	old := createPrivateTemp
	createPrivateTemp = func() (privatetmp.Dirs, error) {
		*calls++
		d, err := privatetmp.CreateIn(tempRoot, cacheRoot)
		*last = d
		return d, err
	}
	t.Cleanup(func() { createPrivateTemp = old })
	return calls, last
}

func flagValue(args []string, flag string) (value string, beforeSeparator bool) {
	i := slices.Index(args, flag)
	if i < 0 || i+1 >= len(args) {
		return "", false
	}
	sep := slices.Index(args, "--")
	return args[i+1], sep < 0 || i < sep
}

func TestNewSessionScratchUsesPairUnderOmacsSandbox(t *testing.T) {
	calls, last := stubPrivateTemp(t)

	scratch, err := newSessionScratch(false, sandboxPlan{Native: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(scratch.Remove)

	if *calls != 1 || scratch != *last {
		t.Errorf("calls = %d, scratch = %+v; want the one pair %+v", *calls, scratch, *last)
	}
}

func TestNewSessionScratchIsPlainTempDirWithoutOmacsSandbox(t *testing.T) {
	calls, _ := stubPrivateTemp(t)
	cases := map[string]struct {
		noSandbox bool
		plan      sandboxPlan
	}{
		"no sandbox":      {true, sandboxPlan{Native: true}},
		"custom launcher": {false, sandboxPlan{}},
	}
	for name, tc := range cases {
		scratch, err := newSessionScratch(tc.noSandbox, tc.plan)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Cleanup(scratch.Remove)
		if scratch.Cache != "" {
			t.Errorf("%s: Cache = %q, want none", name, scratch.Cache)
		}
		if filepath.Dir(scratch.Temp) != filepath.Clean(os.TempDir()) || !strings.HasPrefix(filepath.Base(scratch.Temp), privatetmp.NamePrefix) {
			t.Errorf("%s: Temp = %s, want %s* directly in %s", name, scratch.Temp, privatetmp.NamePrefix, os.TempDir())
		}
	}
	if *calls != 0 {
		t.Errorf("asked for a private pair %d times, want never", *calls)
	}
}

func TestInjectPrivateTemp(t *testing.T) {
	argv := []string{"/omac", "sandbox", "run", "--profile", "default", "--", "claude", "--private-tmp"}
	pair := privatetmp.Dirs{Temp: "/r/T/omac-sandbox-tmp-1", Cache: "/r/C/omac-sandbox-tmp-1"}

	got := injectPrivateTemp(argv, pair, sandboxPlan{Native: true})
	if v, before := flagValue(got, "--private-tmp"); v != pair.Temp || !before {
		t.Errorf("argv = %v, want --private-tmp %s before --", got, pair.Temp)
	}
	if v, before := flagValue(got, "--private-cache"); v != pair.Cache || !before {
		t.Errorf("argv = %v, want --private-cache %s before --", got, pair.Cache)
	}

	if got := injectPrivateTemp(argv, pair, sandboxPlan{}); !slices.Equal(got, argv) {
		t.Errorf("custom launcher argv changed: %v", got)
	}

	got = injectPrivateTemp(argv, privatetmp.Dirs{Temp: pair.Temp}, sandboxPlan{Native: true})
	if v, before := flagValue(got, "--private-tmp"); v != pair.Temp || !before {
		t.Errorf("argv = %v, want --private-tmp %s before -- without a cache directory too", got, pair.Temp)
	}
	if slices.Contains(got, "--private-cache") {
		t.Errorf("argv = %v, want no --private-cache without a cache directory", got)
	}
}

// TestBuiltinLaunchGrantsEachPathOnce sends the command line of a builtin
// launch through the code that turns it into grants. A path granted by two
// flags has two owners, and changing one of them would go unnoticed.
func TestBuiltinLaunchGrantsEachPathOnce(t *testing.T) {
	pair, err := privatetmp.CreateIn(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	workdir, runtimeDir := t.TempDir(), t.TempDir()
	socket := filepath.Join(runtimeDir, "bridge.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	argv, err := sandbox.Expand(config.DefaultLauncherConfig().Sandbox.Profiles["builtin"], sandbox.Inputs{
		Workdir: workdir, Socket: socket, TCPPort: 4000, InnerCmd: []string{"true"}, TmpDir: pair.Temp,
	})
	if err != nil {
		t.Fatal(err)
	}
	argv = injectPrivateTemp(argv, pair, sandboxPlan{Native: true})
	flags, err := sandboxprofile.ParseFlags(argv[3:])
	if err != nil {
		t.Fatal(err)
	}
	merged, _ := sandboxprofile.Merge(&sandboxprofile.Profile{}, flags)
	grants, err := sandboxrun.ResolveGrants(merged, workdir, nil)
	if err != nil {
		t.Fatal(err)
	}

	readWrite, want := slices.Sorted(slices.Values(grants.AllowPaths)), []string{socket, pair.Temp, pair.Cache}
	slices.Sort(want)
	if !slices.Equal(readWrite, want) {
		t.Errorf("read-write grants = %v, want %v", readWrite, want)
	}
	oneWay := slices.Concat(grants.ReadPaths, grants.WritePaths)
	for _, path := range []string{socket, runtimeDir, pair.Temp, pair.Cache} {
		if slices.Contains(oneWay, path) {
			t.Errorf("%s is among the read-only or write-only grants", path)
		}
	}
}

func assertHandsOverPrivateTemp(t *testing.T, command string) {
	t.Helper()
	calls, last := stubPrivateTemp(t)

	got := launchForPTYSocketDir(t, command, ptyLaunchSpec{harness: "opencode"})

	if got.code != ExitOK {
		t.Fatalf("exit code %d\n%s", got.code, got.stderr)
	}
	if *calls != 1 {
		t.Fatalf("asked for a private pair %d times, want once", *calls)
	}
	if v, before := flagValue(got.args, "--private-tmp"); v != last.Temp || !before {
		t.Errorf("sandbox run argv = %v, want --private-tmp %s before --", got.args, last.Temp)
	}
	if v, before := flagValue(got.args, "--private-cache"); v != last.Cache || !before {
		t.Errorf("sandbox run argv = %v, want --private-cache %s before --", got.args, last.Cache)
	}
	if got.env["TMPDIR"] != last.Temp {
		t.Errorf("TMPDIR = %q, want the private temp directory %q", got.env["TMPDIR"], last.Temp)
	}
	for _, dir := range last.Paths() {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s survived the session (stat error: %v)", dir, err)
		}
	}
}

func TestStartHandsOverPrivateTemp(t *testing.T) { assertHandsOverPrivateTemp(t, "start") }
func TestServeHandsOverPrivateTemp(t *testing.T) { assertHandsOverPrivateTemp(t, "serve") }

func TestLaunchWithoutOmacsSandboxKeepsPlainTempDir(t *testing.T) {
	for name, spec := range map[string]ptyLaunchSpec{
		"no sandbox":      {harness: "opencode", noSandbox: true},
		"custom launcher": {harness: "opencode", customLauncher: true},
	} {
		for _, command := range []string{"start", "serve"} {
			t.Run(name+"/"+command, func(t *testing.T) {
				calls, _ := stubPrivateTemp(t)

				got := launchForPTYSocketDir(t, command, spec)

				if got.code != ExitOK {
					t.Fatalf("exit code %d\n%s", got.code, got.stderr)
				}
				if *calls != 0 {
					t.Errorf("asked for a private pair %d times, want never", *calls)
				}
				if slices.Contains(got.args, "--private-tmp") || slices.Contains(got.args, "--private-cache") {
					t.Errorf("argv carries a handover flag: %v", got.args)
				}
				if !strings.HasPrefix(filepath.Base(got.env["TMPDIR"]), privatetmp.NamePrefix) {
					t.Errorf("TMPDIR = %q, want a %s* directory", got.env["TMPDIR"], privatetmp.NamePrefix)
				}
			})
		}
	}
}

func TestPrivateTempFailureStopsLaunch(t *testing.T) {
	for _, command := range []string{"start", "serve"} {
		t.Run(command, func(t *testing.T) {
			old := createPrivateTemp
			createPrivateTemp = func() (privatetmp.Dirs, error) {
				return privatetmp.Dirs{}, errors.New("temp root is closed")
			}
			t.Cleanup(func() { createPrivateTemp = old })

			got := launchForPTYSocketDir(t, command, ptyLaunchSpec{harness: "opencode"})

			if got.code != ExitIOError {
				t.Errorf("exit code %d, want %d\n%s", got.code, ExitIOError, got.stderr)
			}
			if !strings.Contains(got.stderr, "private temp directory: temp root is closed") {
				t.Errorf("stderr does not explain the failure:\n%s", got.stderr)
			}
			if got.args != nil {
				t.Errorf("the sandbox was started anyway: %v", got.args)
			}
		})
	}
}
