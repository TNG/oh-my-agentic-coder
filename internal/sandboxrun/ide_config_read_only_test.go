package sandboxrun

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// ideConfigFixture creates every baseline read-only name in wd, so a name
// added to the baseline is tested too.
func ideConfigFixture(t *testing.T, wd string) []string {
	t.Helper()
	var paths []string
	for _, name := range sandboxprofile.PlatformBaseline().WorkdirReadOnly {
		p := filepath.Join(wd, strings.ReplaceAll(name, "*", "proj"))
		var err error
		if strings.ContainsAny(name, "*?") {
			err = os.WriteFile(p, []byte("{}\n"), 0o644)
		} else {
			err = os.Mkdir(p, 0o755)
		}
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	slices.Sort(paths)
	return paths
}

func readWriteProfile() *sandboxprofile.Profile {
	return &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
}

func TestResolveGrantsMakesWorkdirIDEConfigReadOnly(t *testing.T) {
	wd := t.TempDir()
	want := ideConfigFixture(t, wd)
	if err := os.MkdirAll(filepath.Join(wd, "sub", ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(wd, "main.go"))

	t.Run("read-write workdir", func(t *testing.T) {
		g, err := ResolveGrants(readWriteProfile(), wd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(g.ReadOnlyPaths, want) {
			t.Errorf("ReadOnlyPaths = %v, want %v (only entries directly in the workdir)", g.ReadOnlyPaths, want)
		}
		if !slices.Equal(g.WorkdirReadOnlyNames, sandboxprofile.PlatformBaseline().WorkdirReadOnly) {
			t.Errorf("WorkdirReadOnlyNames = %v, want the baseline list", g.WorkdirReadOnlyNames)
		}
	})

	t.Run("read-only workdir needs nothing", func(t *testing.T) {
		p := readWriteProfile()
		p.Workdir.Access = sandboxprofile.AccessRead
		g, err := ResolveGrants(p, wd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "darwin" {
			t.Skip("the macOS baseline grants $TMPDIR, which holds the test workdir, as writable")
		}
		if len(g.ReadOnlyPaths) != 0 || len(g.WorkdirReadOnlyNames) != 0 {
			t.Errorf("read-only workdir got read-only entries %v / %v", g.ReadOnlyPaths, g.WorkdirReadOnlyNames)
		}
	})

	t.Run("override_deny by name lifts the name", func(t *testing.T) {
		p := readWriteProfile()
		p.Filesystem.OverrideDeny = []string{".vscode"}
		g, err := ResolveGrants(p, wd, nil)
		if err != nil {
			t.Fatal(err)
		}
		vscode := filepath.Join(wd, ".vscode")
		if slices.Contains(g.ReadOnlyPaths, vscode) || slices.Contains(g.WorkdirReadOnlyNames, ".vscode") {
			t.Errorf(".vscode still read-only despite override_deny: %v / %v", g.ReadOnlyPaths, g.WorkdirReadOnlyNames)
		}
		if !slices.Contains(g.ReadOnlyPaths, filepath.Join(wd, ".idea")) {
			t.Errorf("override of .vscode lifted .idea too: %v", g.ReadOnlyPaths)
		}
	})

	t.Run("override_deny lifts a glob by its pattern", func(t *testing.T) {
		p := readWriteProfile()
		p.Filesystem.OverrideDeny = []string{"*.code-workspace"}
		g, err := ResolveGrants(p, wd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(g.ReadOnlyPaths, filepath.Join(wd, "proj.code-workspace")) || slices.Contains(g.WorkdirReadOnlyNames, "*.code-workspace") {
			t.Errorf("*.code-workspace still read-only despite override_deny: %v / %v", g.ReadOnlyPaths, g.WorkdirReadOnlyNames)
		}
	})

	writableOtherwise := map[string]func(*sandboxprofile.Profile){
		"write-only workdir": func(p *sandboxprofile.Profile) { p.Workdir.Access = sandboxprofile.AccessWrite },
		"workdir granted by allow": func(p *sandboxprofile.Profile) {
			p.Workdir.Access = sandboxprofile.AccessNone
			p.Filesystem.Allow = []string{wd}
		},
		"parent granted by write": func(p *sandboxprofile.Profile) {
			p.Workdir.Access = sandboxprofile.AccessRead
			p.Filesystem.Write = []string{filepath.Dir(wd)}
		},
	}
	for name, grant := range writableOtherwise {
		t.Run(name, func(t *testing.T) {
			p := readWriteProfile()
			grant(p)
			g, err := ResolveGrants(p, wd, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(g.ReadOnlyPaths, want) {
				t.Errorf("ReadOnlyPaths = %v, want %v: the workdir is writable", g.ReadOnlyPaths, want)
			}
		})
	}
}

func TestWorkdirWritable(t *testing.T) {
	parent := t.TempDir()
	wd := filepath.Join(parent, "proj")
	if err := os.Mkdir(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	links := t.TempDir()
	linkToWorkdir, linkToParent := filepath.Join(links, "wd"), filepath.Join(links, "parent")
	for target, link := range map[string]string{wd: linkToWorkdir, parent: linkToParent} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name  string
		grant string
		want  bool
	}{
		{"workdir", wd, true},
		{"parent", parent, true},
		{"link to workdir", linkToWorkdir, true},
		{"link to parent", linkToParent, true},
		{"subfolder only", filepath.Join(wd, "sub"), false},
		{"unrelated folder", t.TempDir(), false},
		{"sibling with workdir as prefix", wd + "2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for field, g := range map[string]*Grants{
				"write": {Workdir: wd, WritePaths: []string{tc.grant}},
				"allow": {Workdir: wd, AllowPaths: []string{tc.grant}},
			} {
				if got := g.workdirWritable(); got != tc.want {
					t.Errorf("%s grant %s: workdirWritable() = %v, want %v", field, tc.grant, got, tc.want)
				}
			}
		})
	}
}

// A link's target could be redirected by the agent, and a link to the
// workdir would make all of it read-only, so symlinked entries are skipped.
func TestWorkdirReadOnlySkipsSymlinks(t *testing.T) {
	wd := t.TempDir()
	inside := filepath.Join(wd, "shared-vscode")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inside, filepath.Join(wd, ".vscode")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(wd, ".idea")); err != nil {
		t.Fatal(err)
	}
	g, err := ResolveGrants(readWriteProfile(), wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.ReadOnlyPaths) != 0 {
		t.Errorf("symlinked entries must not be read-only paths, got %v", g.ReadOnlyPaths)
	}
}

func TestBwrapReadOnlyBindLayersBetweenWorkdirBindAndMasks(t *testing.T) {
	wd := t.TempDir()
	vscode := filepath.Join(wd, ".vscode")
	if err := os.Mkdir(vscode, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(vscode, ".env")
	writeFile(t, secret)
	missing := filepath.Join(wd, ".idea")

	g := &Grants{
		Workdir:        wd,
		AllowPaths:     []string{wd},
		ReadOnlyPaths:  []string{missing, vscode},
		ProtectedPaths: []string{secret},
		NetworkMode:    sandboxprofile.ModeBlocked,
	}
	argv, err := BuildBwrapArgv(g, []string{"stage2"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	bind := strings.Index(joined, "--bind "+wd+" "+wd)
	roBind := strings.Index(joined, "--ro-bind "+vscode+" "+vscode)
	mask := strings.LastIndex(joined, secret)
	if bind < 0 || roBind < 0 || mask < 0 {
		t.Fatalf("argv lacks the workdir bind, the read-only bind or the mask: %v", argv)
	}
	if bind >= roBind || roBind >= mask {
		t.Errorf("want workdir bind < read-only bind < mask, got %d < %d < %d: %v", bind, roBind, mask, argv)
	}
	if strings.Contains(joined, missing) {
		t.Errorf("bwrap cannot mount over a missing path, but argv names %s: %v", missing, argv)
	}
}

func TestSBPLReadOnlyDeniesWritesButNotReads(t *testing.T) {
	const wd = "/Users/u/project"
	vscode := wd + "/.vscode"
	g := &Grants{
		Workdir:              wd,
		AllowPaths:           []string{wd},
		ReadOnlyPaths:        []string{vscode},
		WorkdirReadOnlyNames: sandboxprofile.PlatformBaseline().WorkdirReadOnly,
		NetworkMode:          sandboxprofile.ModeBlocked,
	}
	lines := strings.Split(GenerateSBPL(g), "\n")

	lastWriteAllow := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "(allow file-write*") {
			lastWriteAllow = i
		}
	}
	deny := fmt.Sprintf("(deny file-write* (subpath %q))", vscode)
	if i := indexOfLine(lines, deny); i < 0 || i < lastWriteAllow {
		t.Errorf("%s must follow the last write allow (line %d), found at %d", deny, lastWriteAllow, i)
	}
	for _, l := range lines {
		if strings.Contains(l, vscode) && strings.HasPrefix(l, "(deny file-read") {
			t.Errorf("read-only path must stay readable, got %s", l)
		}
	}

	var res []*regexp.Regexp
	for _, l := range lines {
		if re, ok := strings.CutPrefix(l, `(deny file-write* (regex #"`); ok {
			if i := indexOfLine(lines, l); i < lastWriteAllow {
				t.Errorf("%s precedes the last write allow", l)
			}
			res = append(res, regexp.MustCompile(strings.TrimSuffix(re, `"))`)))
		}
	}
	matches := func(p string) bool {
		return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(p) })
	}
	for _, p := range []string{vscode, vscode + "/tasks.json", wd + "/.VSCODE/tasks.json", wd + "/.v\u017fcode/tasks.json", wd + "/proj.code-wor\u212aspace", wd + "/.idea", wd + "/.run/x.run.xml", wd + "/proj.code-workspace"} {
		if !matches(p) {
			t.Errorf("%s must be closed to writes, also when missing at launch", p)
		}
	}
	for _, p := range []string{wd + "/main.go", wd + "/.vscodex", wd + "/sub/.vscode/tasks.json", wd + "/sub/proj.code-workspace", "/Users/u/other/.vscode"} {
		if matches(p) {
			t.Errorf("%s must stay writable", p)
		}
	}
}

func TestResolveGrantsNoticesWhenIDEConfigIsNotWriteProtected(t *testing.T) {
	t.Run("unreadable workdir", func(t *testing.T) {
		if runtime.GOOS == "darwin" {
			t.Skip("the macOS name rule still protects the names")
		}
		wd := t.TempDir()
		if err := os.Chmod(wd, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(wd, 0o700) })
		if _, err := os.ReadDir(wd); err == nil {
			t.Skip("the workdir is still listable (running as root?)")
		}
		var notices strings.Builder
		if _, err := ResolveGrants(readWriteProfile(), wd, &notices); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(notices.String(), "IDE config in "+wd+" is not write-protected") {
			t.Errorf("want a notice that nothing is protected, got %q", notices.String())
		}
	})
	t.Run("macOS name rule cannot be spelled", func(t *testing.T) {
		if runtime.GOOS != "darwin" {
			t.Skip("only the macOS profile uses the name rule")
		}
		wd := filepath.Join(t.TempDir(), `quo"te`)
		if err := os.Mkdir(wd, 0o755); err != nil {
			t.Fatal(err)
		}
		var notices strings.Builder
		if _, err := ResolveGrants(readWriteProfile(), wd, &notices); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(notices.String(), "created in "+wd+" during this session is not write-protected") {
			t.Errorf("want a notice that new entries are not protected, got %q", notices.String())
		}
	})
}
