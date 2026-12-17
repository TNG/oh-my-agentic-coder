package sandboxrun

import (
	"bytes"
	"maps"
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
