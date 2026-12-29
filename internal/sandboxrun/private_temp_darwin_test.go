//go:build darwin

package sandboxrun

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestRunDirectUsesAndRemovesItsOwnPair(t *testing.T) {
	writeScanProfile(t, 1000)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TMPPREFIX", "")
	calls := stubPrivateTemp(t)
	var childEnv map[string]string
	var tmpDuringRun os.FileInfo
	old := runChild
	runChild = func(_ []string, env []string, _ string, _ func(int)) (int, error) {
		childEnv = envMap(env)
		tmpDuringRun, _ = os.Stat(childEnv["TMPDIR"])
		return 0, nil
	}
	t.Cleanup(func() { runChild = old })
	var stderr bytes.Buffer

	code := Run(Options{
		Flags:   &sandboxprofile.Flags{ProfileRef: "scan", InnerArgv: []string{"true"}},
		Workdir: t.TempDir(),
		Stderr:  &stderr,
	})

	if code != 0 || *calls != 1 {
		t.Fatalf("code = %d, pairs created = %d\n%s", code, *calls, stderr.String())
	}
	name := filepath.Base(childEnv["TMPDIR"])
	if !strings.HasPrefix(name, privatetmp.NamePrefix) {
		t.Errorf("child TMPDIR = %q, want a %s* directory", childEnv["TMPDIR"], privatetmp.NamePrefix)
	}
	if childEnv[privatetmp.SuffixEnv] != name {
		t.Errorf("child %s = %q, want %q", privatetmp.SuffixEnv, childEnv[privatetmp.SuffixEnv], name)
	}
	if want := filepath.Join(childEnv["TMPDIR"], "zsh"); childEnv["TMPPREFIX"] != want {
		t.Errorf("child TMPPREFIX = %q, want %q: zsh writes its here-documents there", childEnv["TMPPREFIX"], want)
	}
	if tmpDuringRun == nil || !tmpDuringRun.IsDir() {
		t.Errorf("TMPDIR did not exist while the child ran")
	}
	assertGone(t, childEnv["TMPDIR"])
}

func TestRunStopsWhenPairCannotBeCreated(t *testing.T) {
	writeScanProfile(t, 1000)
	failPrivateTemp(t)
	children := stubChild(t, 0)
	var stderr bytes.Buffer

	code := Run(Options{
		Flags:   &sandboxprofile.Flags{ProfileRef: "scan", InnerArgv: []string{"true"}},
		Workdir: t.TempDir(),
		Stderr:  &stderr,
	})

	if code != 1 || *children != 0 {
		t.Fatalf("code = %d, child runs = %d; want a refusal before the child starts\n%s", code, *children, stderr.String())
	}
	if !strings.Contains(stderr.String(), "private temp directory: temp root is closed") {
		t.Errorf("stderr does not explain the failure:\n%s", stderr.String())
	}
}

// allowRule matches a profile line that allows operations on one path.
var allowRule = regexp.MustCompile(`(?m)^\(allow (.+) \((subpath|literal) "([^"]*)"\)\)$`)

// TestRunProfileOpensOnlyThePairInTheTempTree reads the Seatbelt profile that
// Run hands to sandbox-exec. The tests that start a real sandbox do not go
// through Run.
func TestRunProfileOpensOnlyThePairInTheTempTree(t *testing.T) {
	writeScanProfile(t, 1000)
	tempRoot, cacheRoot, workdir := t.TempDir(), t.TempDir(), t.TempDir()
	var pair privatetmp.Dirs
	oldCreate := createPrivateTemp
	createPrivateTemp = func() (privatetmp.Dirs, error) {
		var err error
		pair, err = privatetmp.CreateIn(tempRoot, cacheRoot)
		return pair, err
	}
	t.Cleanup(func() { createPrivateTemp = oldCreate })
	t.Setenv("PATH", "/usr/bin:/bin")
	var profile string
	var env map[string]string
	old := runChild
	runChild = func(argv []string, childEnv []string, _ string, _ func(int)) (int, error) {
		if len(argv) > 2 && argv[1] == "-p" {
			profile = argv[2]
		}
		env = envMap(childEnv)
		return 0, nil
	}
	t.Cleanup(func() { runChild = old })

	code := Run(Options{
		Flags:   &sandboxprofile.Flags{ProfileRef: "scan", InnerArgv: []string{"true"}},
		Workdir: workdir,
		Stderr:  os.Stderr,
	})
	if code != 0 || profile == "" {
		t.Fatalf("exit code %d, profile captured: %t", code, profile != "")
	}

	wrapper, _, _ := strings.Cut(env["PATH"], ":")
	if filepath.Dir(wrapper) != tempRoot || !strings.HasPrefix(filepath.Base(wrapper), "omac-shims-") {
		t.Fatalf("first PATH entry = %q, want the mktemp wrapper folder beside the temp folder in %s", wrapper, tempRoot)
	}
	rule := func(format, path string) string { return strings.ReplaceAll(format, "PATH", sbplQuote(path)) }

	for _, want := range []string{
		rule("(allow file-read* (subpath PATH))", pair.Temp),
		rule("(allow file-write* (subpath PATH))", pair.Temp),
		rule("(allow file-read* (subpath PATH))", pair.Cache),
		rule("(allow file-write* (subpath PATH))", pair.Cache),
		rule("(allow file-read* (literal PATH))", filepath.Join(tempRoot, "xcrun_db")),
		rule("(allow file-read* (subpath PATH))", wrapper),
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("profile lacks %s", want)
		}
	}
	if mustNot := rule("(allow file-write* (subpath PATH))", wrapper); strings.Contains(profile, mustNot) {
		t.Errorf("profile contains %s", mustNot)
	}
	// The profile names a path as granted and with its links resolved.
	unlinked := func(path string) string { return strings.TrimPrefix(path, "/private") }
	own := []string{pair.Temp, pair.Cache, wrapper, workdir, filepath.Join(tempRoot, "xcrun_db")}
	for i, path := range own {
		own[i] = unlinked(path)
	}
	for _, match := range allowRule.FindAllStringSubmatch(profile, -1) {
		operations, kind, path := match[1], match[2], match[3]
		if operations == "file-read-metadata" || slices.Contains(own, unlinked(path)) {
			continue
		}
		for _, tree := range append(sandboxprofile.TempTrees(), tempRoot, cacheRoot) {
			inside := pathutil.UnderCanonical(tree, path)
			above := kind == "subpath" && pathutil.UnderCanonical(path, tree)
			if inside || above {
				t.Errorf("profile opens more of %s than the session's own folders: %s", tree, match[0])
				break
			}
		}
	}
	for _, line := range strings.Split(profile, "\n") {
		if strings.Contains(line, "xcrun_db") && !strings.HasPrefix(line, "(allow file-read* (literal") {
			t.Errorf("the xcrun cache must be readable only: %s", line)
		}
	}
}
