package sandboxrun

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// recordChildEnv replaces the sandboxed child with a stand-in that keeps the
// environment it was started with.
func recordChildEnv(t *testing.T) *[]string {
	t.Helper()
	env := new([]string)
	old := runChild
	runChild = func(_ []string, childEnv []string, _ string, _ func(int)) (int, error) {
		*env = childEnv
		return 0, nil
	}
	t.Cleanup(func() { runChild = old })
	return env
}

// stubPrivateTemp makes ensurePrivateTemp get a pair below test folders and
// counts how often it asks for one.
func stubPrivateTemp(t *testing.T) (calls *int) {
	t.Helper()
	calls = new(int)
	tempRoot, cacheRoot := t.TempDir(), t.TempDir()
	old := createPrivateTemp
	createPrivateTemp = func() (privatetmp.Dirs, error) {
		*calls++
		return privatetmp.CreateIn(tempRoot, cacheRoot)
	}
	t.Cleanup(func() { createPrivateTemp = old })
	return calls
}

func failPrivateTemp(t *testing.T) {
	t.Helper()
	old := createPrivateTemp
	createPrivateTemp = func() (privatetmp.Dirs, error) {
		return privatetmp.Dirs{}, errors.New("temp root is closed")
	}
	t.Cleanup(func() { createPrivateTemp = old })
}

func assertGone(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s still exists (stat error: %v)", p, err)
		}
	}
}

func TestEnsurePrivateTempCreatesPairOnDarwin(t *testing.T) {
	calls := stubPrivateTemp(t)
	flags := &sandboxprofile.Flags{}

	cleanup, err := ensurePrivateTemp("darwin", flags)
	if err != nil {
		t.Fatal(err)
	}

	if *calls != 1 || flags.PrivateTmp == "" || filepath.Base(flags.PrivateCache) != filepath.Base(flags.PrivateTmp) {
		t.Fatalf("calls = %d, flags = %+v; want one fresh pair in the flags", *calls, flags)
	}
	for _, dir := range []string{flags.PrivateTmp, flags.PrivateCache} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Errorf("%s is not a directory: %v", dir, err)
		}
	}
	cleanup()
	assertGone(t, flags.PrivateTmp, flags.PrivateCache)
}

func TestEnsurePrivateTempKeepsHandedOverPair(t *testing.T) {
	calls := stubPrivateTemp(t)
	handedOver, err := privatetmp.CreateIn(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	flags := &sandboxprofile.Flags{PrivateTmp: handedOver.Temp, PrivateCache: handedOver.Cache}

	cleanup, err := ensurePrivateTemp("darwin", flags)
	if err != nil {
		t.Fatal(err)
	}
	cleanup()

	if *calls != 0 {
		t.Errorf("created a second pair although one was handed over")
	}
	if flags.PrivateTmp != handedOver.Temp || flags.PrivateCache != handedOver.Cache {
		t.Errorf("flags changed to %+v", flags)
	}
	for _, dir := range handedOver.Paths() {
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("cleanup removed the launching command's directory %s: %v", dir, err)
		}
	}
}

func TestEnsurePrivateTempDoesNothingOffDarwin(t *testing.T) {
	calls := stubPrivateTemp(t)
	flags := &sandboxprofile.Flags{}

	cleanup, err := ensurePrivateTemp("linux", flags)
	if err != nil {
		t.Fatal(err)
	}
	cleanup()

	if *calls != 0 || flags.PrivateTmp != "" || flags.PrivateCache != "" {
		t.Errorf("calls = %d, flags = %+v; want nothing created", *calls, flags)
	}
}

func TestEnsurePrivateTempFailureIsAnError(t *testing.T) {
	failPrivateTemp(t)
	flags := &sandboxprofile.Flags{}

	if _, err := ensurePrivateTemp("darwin", flags); err == nil {
		t.Fatal("no error although the pair could not be created")
	}
	if flags.PrivateTmp != "" || flags.PrivateCache != "" {
		t.Errorf("flags = %+v, want them untouched", flags)
	}
}

func TestXcrunCacheFile(t *testing.T) {
	withTemp := &sandboxprofile.Flags{PrivateTmp: "/r/T/omac-sandbox-tmp-1"}
	cases := map[string]struct {
		goos  string
		flags *sandboxprofile.Flags
		want  string
	}{
		"macOS session":            {"darwin", withTemp, "/r/T/xcrun_db"},
		"linux":                    {"linux", withTemp, ""},
		"no private temp on macOS": {"darwin", &sandboxprofile.Flags{}, ""},
	}
	for name, tc := range cases {
		if got := xcrunCacheFile(tc.goos, tc.flags); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestPrivateTempEnv(t *testing.T) {
	const tmp = "/r/T/omac-sandbox-tmp-7"
	cases := map[string]struct {
		flags sandboxprofile.Flags
		want  map[string]string
	}{
		"nothing handed over": {sandboxprofile.Flags{}, map[string]string{}},
		"temp directory only": {sandboxprofile.Flags{PrivateTmp: tmp}, map[string]string{"TMPDIR": tmp}},
		"pair": {
			sandboxprofile.Flags{PrivateTmp: tmp, PrivateCache: "/r/C/omac-sandbox-tmp-7"},
			map[string]string{"TMPDIR": tmp, "DIRHELPER_USER_DIR_SUFFIX": "omac-sandbox-tmp-7"},
		},
	}
	for name, tc := range cases {
		got := privateTempEnv(&tc.flags)
		if !maps.Equal(got, tc.want) && (len(got) != 0 || len(tc.want) != 0) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

func TestRunGivesChildThePrivateTempNotTheInheritedOne(t *testing.T) {
	writeScanProfile(t, 1000)
	pair, err := privatetmp.CreateIn(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("DIRHELPER_USER_DIR_SUFFIX", "host-value")
	childEnv := recordChildEnv(t)
	var stderr bytes.Buffer

	code := Run(Options{
		Flags: &sandboxprofile.Flags{
			ProfileRef: "scan", InnerArgv: []string{"true"},
			PrivateTmp: pair.Temp, PrivateCache: pair.Cache,
		},
		Workdir: t.TempDir(),
		Stderr:  &stderr,
	})

	if code != 0 {
		t.Fatalf("exit code %d\n%s", code, stderr.String())
	}
	env := envMap(*childEnv)
	if env["TMPDIR"] != pair.Temp {
		t.Errorf("child TMPDIR = %q, want the private temp directory %q", env["TMPDIR"], pair.Temp)
	}
	if want := filepath.Base(pair.Temp); env["DIRHELPER_USER_DIR_SUFFIX"] != want {
		t.Errorf("child DIRHELPER_USER_DIR_SUFFIX = %q, want %q", env["DIRHELPER_USER_DIR_SUFFIX"], want)
	}
}

func TestRunRejectsMissingPrivateTemp(t *testing.T) {
	writeScanProfile(t, 1000)
	children := stubChild(t, 0)
	var stderr bytes.Buffer

	code := Run(Options{
		Flags: &sandboxprofile.Flags{
			ProfileRef: "scan", InnerArgv: []string{"true"},
			PrivateTmp: filepath.Join(t.TempDir(), "missing"),
		},
		Workdir: t.TempDir(),
		Stderr:  &stderr,
	})

	if code != 1 || *children != 0 {
		t.Fatalf("code = %d, child runs = %d; want a refusal before the child starts\n%s", code, *children, stderr.String())
	}
	if !strings.Contains(stderr.String(), "private temp directory") {
		t.Errorf("stderr does not name the private temp directory:\n%s", stderr.String())
	}
}

// The session's folders lie in a directory other programs write to. A
// symlink in the place of one would make its target the session's folder.
func TestRunRejectsSymlinkedPrivateDirs(t *testing.T) {
	for _, which := range []string{"temp", "cache"} {
		t.Run(which, func(t *testing.T) {
			writeScanProfile(t, 1000)
			children := stubChild(t, 0)
			var stderr bytes.Buffer
			tempRoot, cacheRoot, target := t.TempDir(), t.TempDir(), t.TempDir()
			dirs := map[string]string{
				"temp":  filepath.Join(tempRoot, "omac-sandbox-tmp-1"),
				"cache": filepath.Join(cacheRoot, "omac-sandbox-tmp-1"),
			}
			for name, dir := range dirs {
				var err error
				if name == which {
					err = os.Symlink(target, dir)
				} else {
					err = os.Mkdir(dir, 0o700)
				}
				if err != nil {
					t.Fatal(err)
				}
			}

			code := Run(Options{
				Flags: &sandboxprofile.Flags{
					ProfileRef: "scan", InnerArgv: []string{"true"},
					PrivateTmp: dirs["temp"], PrivateCache: dirs["cache"],
				},
				Workdir: t.TempDir(),
				Stderr:  &stderr,
			})

			if code != 1 || *children != 0 {
				t.Fatalf("code = %d, child runs = %d; want a refusal before the child starts\n%s", code, *children, stderr.String())
			}
			if !strings.Contains(stderr.String(), "symbolic link") {
				t.Errorf("stderr does not say that the %s directory is a symbolic link:\n%s", which, stderr.String())
			}
		})
	}
}
