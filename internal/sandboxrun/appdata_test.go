package sandboxrun

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// dataLayout is one host data base holding this launch's own data folder,
// the folder of another workdir and the host's shared OpenCode data.
type dataLayout struct {
	root, host, workdir, own, sibling, hostOpenCode string
}

func newDataLayout(t *testing.T) dataLayout {
	t.Helper()
	root := dataTestRoot(t)
	host := filepath.Join(root, "share")
	workdir := canonicalPath(t.TempDir())
	l := dataLayout{
		root:         root,
		host:         host,
		workdir:      workdir,
		own:          appdata.WorkdirDataDir(host, workdir),
		sibling:      appdata.WorkdirDataDir(host, "/projects/other"),
		hostOpenCode: filepath.Join(host, "opencode"),
	}
	for _, dir := range []string{l.own, l.sibling, l.hostOpenCode, filepath.Join(host, "opentui")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XDG_DATA_HOME", host)
	return l
}

// dataTestRoot returns a folder that the platform baseline does not grant.
func dataTestRoot(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return canonicalPath(t.TempDir())
	}
	// Away from the temp tree that holds the session's own granted folders:
	// a data folder that another grant reaches is refused.
	root, err := os.MkdirTemp(".", ".data-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	return canonicalPath(abs)
}

func (l dataLayout) flags(inner ...string) *sandboxprofile.Flags {
	if len(inner) == 0 {
		inner = []string{"true"}
	}
	return &sandboxprofile.Flags{
		ProfileRef:   "data",
		InnerArgv:    inner,
		DataDir:      l.own,
		DataDB:       filepath.Join(l.own, "opencode", "opencode.db"),
		DataWorkdir:  l.workdir,
		DataIsolated: true,
	}
}

// dataLaunch is what one Run reported: its refusal, if any, and what the
// child it started would have received.
type dataLaunch struct {
	err          error
	childStarted bool
	argv, env    []string
}

// launchData writes filesystem and environment sections into the "data"
// profile and runs the inner process in workdir with a stubbed child.
func launchData(t *testing.T, workdir string, filesystem, environment map[string]any, f *sandboxprofile.Flags) dataLaunch {
	t.Helper()
	home := stagedHome(t)
	t.Setenv("OMAC_CACHE_DIR", "")
	dir := filepath.Join(home, ".config", "omac", "sandbox-profiles")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if environment == nil {
		environment = map[string]any{"allow_vars": []string{"PATH", "HOME"}}
	}
	profile, err := json.Marshal(map[string]any{
		"workdir":     map[string]string{"access": "readwrite"},
		"network":     map[string]string{"mode": "open"},
		"filesystem":  filesystem,
		"environment": environment,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data.json"), profile, 0o644); err != nil {
		t.Fatal(err)
	}

	var got dataLaunch
	old := runChild
	runChild = func(argv, env []string, _ string, _ func(int)) (int, error) {
		got.childStarted, got.argv, got.env = true, argv, env
		return 0, nil
	}
	t.Cleanup(func() { runChild = old })

	var stderr bytes.Buffer
	if code := Run(Options{Flags: f, Workdir: workdir, Stderr: &stderr}); code != 0 {
		got.err = errors.New(stderr.String())
	}
	return got
}

var sbplSubpath = regexp.MustCompile(`\(allow file-(read|write)\* \(subpath "([^"]*)"\)\)`)

// access returns the folders the child's sandbox makes readable and
// writable, read from the backend argv: bwrap binds on Linux, Seatbelt
// subpath rules on macOS.
func (l dataLaunch) access() (read, write []string) {
	if len(l.argv) == 0 {
		return nil, nil
	}
	if filepath.Base(l.argv[0]) == "bwrap" {
		for i := 0; i+2 < len(l.argv); i++ {
			src, dst := l.argv[i+1], l.argv[i+2]
			switch l.argv[i] {
			case "--bind", "--bind-try":
				read, write = append(read, dst), append(write, dst)
			case "--ro-bind", "--ro-bind-try":
				if src == dst {
					read = append(read, dst)
				}
			}
		}
		return read, write
	}
	for _, m := range sbplSubpath.FindAllStringSubmatch(strings.Join(l.argv, "\n"), -1) {
		if m[1] == "read" {
			read = append(read, m[2])
		} else {
			write = append(write, m[2])
		}
	}
	return read, write
}

var sbplReadDeny = regexp.MustCompile(`\(deny file-read\* \(subpath "([^"]*)"\)\)`)

// hidden reports whether the backend argv masks path: on Linux the last
// mount over it is a tmpfs or a bind of something else, on macOS a
// Seatbelt rule denies reading it.
func (l dataLaunch) hidden(path string) bool {
	if len(l.argv) == 0 || filepath.Base(l.argv[0]) != "bwrap" {
		var denied []string
		for _, m := range sbplReadDeny.FindAllStringSubmatch(strings.Join(l.argv, "\n"), -1) {
			denied = append(denied, m[1])
		}
		return covered(path, denied)
	}
	hidden := false
	for i := 1; i+1 < len(l.argv) && l.argv[i] != "--"; i++ {
		switch op := l.argv[i]; op {
		case "--tmpfs":
			if covered(path, []string{l.argv[i+1]}) {
				hidden = true
			}
		case "--bind", "--bind-try", "--ro-bind", "--ro-bind-try":
			if i+2 < len(l.argv) && covered(path, []string{l.argv[i+2]}) {
				hidden = l.argv[i+1] != l.argv[i+2]
			}
		}
	}
	return hidden
}

func covered(path string, roots []string) bool {
	return slices.ContainsFunc(roots, func(r string) bool { return atOrBelow(path, r) })
}

func TestDataBoundary(t *testing.T) {
	type fixture struct {
		filesystem map[string]any
		flags      *sandboxprofile.Flags
	}
	withDataDir := func(dir func(l dataLayout) string) func(*testing.T, dataLayout) fixture {
		return func(_ *testing.T, l dataLayout) fixture {
			f := l.flags()
			f.DataDir = dir(l)
			return fixture{flags: f}
		}
	}
	cases := []struct {
		name string
		// setup returns the profile's filesystem section and the flags.
		setup func(t *testing.T, l dataLayout) fixture
		// refusal names the path the refusal must mention; empty means
		// the launch must start with exactly its own data writable.
		refusal func(l dataLayout) string
	}{
		{
			name:  "own data only",
			setup: func(t *testing.T, l dataLayout) fixture { return fixture{flags: l.flags()} },
		},
		{
			name: "read grant on the host data base",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{"read": []string{l.host}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return l.host },
		},
		{
			name: "socket folder grant on the host data base",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{"allow_unix_dir": []string{l.host}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return l.host },
		},
		{
			name: "read grant from the command line",
			setup: func(t *testing.T, l dataLayout) fixture {
				f := l.flags()
				f.Read = []string{l.host}
				return fixture{flags: f}
			},
			refusal: func(l dataLayout) string { return l.host },
		},
		{
			name: "write grant on the shared workdirs folder",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{"write": []string{filepath.Dir(filepath.Dir(l.own))}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return filepath.Dir(filepath.Dir(l.own)) },
		},
		{
			name: "read and write grants combined over the own data's parent",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{
					"read":  []string{filepath.Dir(l.own)},
					"write": []string{filepath.Dir(l.own)},
				}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return filepath.Dir(l.own) },
		},
		{
			name: "grant on the host's OpenCode data",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{"allow": []string{l.hostOpenCode}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return l.hostOpenCode },
		},
		{
			name: "grant on the host's OpenTUI data",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{"read": []string{filepath.Join(l.host, "opentui")}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return filepath.Join(l.host, "opentui") },
		},
		{
			name: "grant on another workdir's data",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{"read": []string{l.sibling}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return l.sibling },
		},
		{
			name: "grant through a symlink alias of the workdirs folder",
			setup: func(t *testing.T, l dataLayout) fixture {
				alias := filepath.Join(l.root, "alias")
				if err := os.Symlink(filepath.Dir(filepath.Dir(l.own)), alias); err != nil {
					t.Fatal(err)
				}
				return fixture{filesystem: map[string]any{"read": []string{alias}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return filepath.Join(l.root, "alias") },
		},
		{
			name: "grant on the own data folder itself",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{"allow": []string{l.own}}, flags: l.flags()}
			},
		},
		{
			name: "grant inside the own data folder",
			setup: func(t *testing.T, l dataLayout) fixture {
				inside := filepath.Join(l.own, "opencode")
				if err := os.Mkdir(inside, 0o700); err != nil {
					t.Fatal(err)
				}
				return fixture{filesystem: map[string]any{"read": []string{inside}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return filepath.Join(l.own, "opencode") + " lies inside" },
		},
		{
			name: "deny over the own data",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{filesystem: map[string]any{"deny": []string{filepath.Join(l.host, "omac", "workdirs")}}, flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return filepath.Join(l.host, "omac", "workdirs") },
		},
		{
			name: "own data swapped for a link to another workdir's data",
			setup: func(t *testing.T, l dataLayout) fixture {
				if err := os.Remove(l.own); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(l.sibling, l.own); err != nil {
					t.Fatal(err)
				}
				return fixture{flags: l.flags()}
			},
			refusal: func(l dataLayout) string { return l.own },
		},
		{
			name: "program directory added by the backend",
			setup: func(t *testing.T, l dataLayout) fixture {
				bin := filepath.Join(l.sibling, "bin")
				if err := os.MkdirAll(bin, 0o755); err != nil {
					t.Fatal(err)
				}
				tool := filepath.Join(bin, "tool")
				if err := os.WriteFile(tool, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				return fixture{flags: l.flags(tool)}
			},
			refusal: func(l dataLayout) string { return filepath.Join(l.sibling, "bin") },
		},
		{
			name: "learn mode",
			setup: func(t *testing.T, l dataLayout) fixture {
				f := l.flags()
				f.Learn = true
				return fixture{flags: f}
			},
			refusal: func(l dataLayout) string { return "/" },
		},
		{
			name: "data folder chosen for another workdir",
			setup: func(t *testing.T, l dataLayout) fixture {
				f := l.flags()
				f.DataDir = l.sibling
				return fixture{flags: f}
			},
			refusal: func(l dataLayout) string { return l.sibling },
		},
		{
			name: "child would run in another workdir",
			setup: func(t *testing.T, l dataLayout) fixture {
				f := l.flags()
				f.DataWorkdir = "/projects/other"
				return fixture{flags: f}
			},
			refusal: func(l dataLayout) string { return "/projects/other" },
		},
		{
			name: "data folder under another data base",
			setup: func(t *testing.T, l dataLayout) fixture {
				dir := appdata.WorkdirDataDir(filepath.Join(l.root, "elsewhere"), l.workdir)
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				f := l.flags()
				f.DataDir, f.DataDB = dir, filepath.Join(dir, "opencode", "opencode.db")
				return fixture{filesystem: map[string]any{"read": []string{filepath.Join(l.host, "omac")}}, flags: f}
			},
			refusal: func(l dataLayout) string { return filepath.Join(l.root, "elsewhere") },
		},
		{
			name: "global data folder other than the host data base",
			setup: func(t *testing.T, l dataLayout) fixture {
				f := l.flags()
				f.DataDir, f.DataDB, f.DataIsolated = l.root, filepath.Join(l.root, "opencode", "opencode.db"), false
				return fixture{flags: f}
			},
			refusal: func(l dataLayout) string { return l.root },
		},
		{
			name:    "root as the data folder",
			setup:   withDataDir(func(dataLayout) string { return "/" }),
			refusal: func(dataLayout) string { return "/ is not the data folder" },
		},
		{
			name: "only a database",
			setup: func(t *testing.T, l dataLayout) fixture {
				return fixture{flags: &sandboxprofile.Flags{ProfileRef: "data", InnerArgv: []string{"true"}, DataDB: filepath.Join(l.own, "opencode", "opencode.db")}}
			},
			refusal: func(dataLayout) string { return "--data-dir" },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newDataLayout(t)
			fx := tc.setup(t, l)
			got := launchData(t, l.workdir, fx.filesystem, nil, fx.flags)
			read, write := got.access()
			ownWritable := covered(l.own, write)
			siblingReadable := covered(l.sibling, read)
			hostReadable := covered(l.hostOpenCode, read)
			if tc.refusal != nil {
				if got.err == nil || got.childStarted {
					t.Fatalf("conflicting grant reached the agent: own writable %v, other workdir readable %v, host OpenCode readable %v",
						ownWritable, siblingReadable, hostReadable)
				}
				if want := tc.refusal(l); !strings.Contains(got.err.Error(), want) {
					t.Errorf("refusal does not name %s:\n%v", want, got.err)
				}
				msg := got.err.Error()
				if strings.Contains(msg, " grant on ") || strings.Contains(msg, "the deny on ") {
					if named, inProfile := strings.Contains(msg, "data.json"), fx.filesystem != nil; named != inProfile {
						t.Errorf("refusal names the profile file: %v, want %v:\n%v", named, inProfile, msg)
					}
				}
				t.Log(got.err)
				return
			}
			if got.err != nil || !got.childStarted {
				t.Fatalf("launch refused: %v", got.err)
			}
			if !ownWritable || got.hidden(l.own) || siblingReadable || hostReadable {
				t.Fatalf("wrong effective data grants: own writable %v, own hidden %v", ownWritable, got.hidden(l.own))
			}
		})
	}

	t.Run("global scope hides every workdir's data under a grant on the data base", func(t *testing.T) {
		l := newDataLayout(t)
		f := l.flags()
		f.DataDir, f.DataDB, f.DataIsolated = l.host, filepath.Join(l.host, "opencode", "opencode.db"), false
		env := map[string]any{"allow_vars": []string{"PATH", "HOME", "XDG_DATA_HOME"}}
		got := launchData(t, l.workdir, map[string]any{"read": []string{l.host}}, env, f)
		if got.err != nil || !got.childStarted {
			t.Fatalf("launch refused: %v", got.err)
		}
		read, _ := got.access()
		if !covered(l.hostOpenCode, read) || got.hidden(l.hostOpenCode) {
			t.Error("the grant on the data base does not reach the host's OpenCode data")
		}
		for _, dir := range []string{l.own, l.sibling} {
			if !got.hidden(dir) {
				t.Errorf("%s is not hidden:\n%s", dir, strings.Join(got.argv, " "))
			}
		}
	})

	t.Run("a workdir inside hidden or replaced data", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			parent   func(l dataLayout) string
			isolated bool
			refusal  string // empty: the agent starts
		}{
			{name: "worktree in the host's OpenCode data", parent: func(l dataLayout) string { return l.hostOpenCode }, isolated: true, refusal: "or choose --data-scope global"},
			{name: "worktree in the host's OpenCode data, global scope", parent: func(l dataLayout) string { return l.hostOpenCode }},
			{name: "worktree in a workdir's data", parent: func(l dataLayout) string { return l.sibling }, isolated: true, refusal: "git worktree move"},
			{name: "worktree in a workdir's data, global scope", parent: func(l dataLayout) string { return l.sibling }, refusal: "git worktree move"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				l := newDataLayout(t)
				l.workdir = filepath.Join(tc.parent(l), "worktree", "p", "f")
				l.own = appdata.WorkdirDataDir(l.host, l.workdir)
				for _, dir := range []string{l.workdir, l.own} {
					if err := os.MkdirAll(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				f := l.flags()
				if !tc.isolated {
					f.DataDir, f.DataDB, f.DataIsolated = l.host, filepath.Join(l.hostOpenCode, "opencode.db"), false
				}
				env := map[string]any{"allow_vars": []string{"PATH", "HOME", "XDG_DATA_HOME"}}
				got := launchData(t, l.workdir, nil, env, f)
				if tc.refusal == "" {
					if got.err != nil || !got.childStarted {
						t.Fatalf("launch refused: %v", got.err)
					}
					return
				}
				if got.err == nil || got.childStarted || !strings.Contains(got.err.Error(), "cannot start in "+l.workdir) || !strings.Contains(got.err.Error(), tc.refusal) {
					t.Fatalf("launch error = %v, want a refusal naming %s and %q", got.err, l.workdir, tc.refusal)
				}
			})
		}
	})

	t.Run("a workdir inside the default data home while XDG_DATA_HOME points elsewhere", func(t *testing.T) {
		home := canonicalPath(t.TempDir())
		t.Setenv("HOME", home)
		t.Setenv("XDG_DATA_HOME", "/data")
		shared := filepath.Join(home, ".local", "share", "omac")
		workdir := filepath.Join(appdata.WorkdirDataDir(filepath.Dir(shared), "/projects/a"), "opencode", "worktree", "f")
		for _, isolated := range []bool{true, false} {
			if err := CheckWorkdirOutsideData(workdir, "/data", isolated, nil); err == nil || !strings.Contains(err.Error(), shared) {
				t.Errorf("isolated %v: %v, want a refusal naming %s", isolated, err, shared)
			}
			if err := CheckWorkdirOutsideData(workdir, "/data", isolated, []string{"~/.local/share/omac"}); err != nil {
				t.Errorf("isolated %v: refused although the profile lifts the protection: %v", isolated, err)
			}
		}
	})

	t.Run("no data flags change nothing", func(t *testing.T) {
		l := newDataLayout(t)
		got := launchData(t, l.workdir, map[string]any{"read": []string{l.host}}, nil, &sandboxprofile.Flags{ProfileRef: "data", InnerArgv: []string{"true"}})
		if got.err != nil || !got.childStarted {
			t.Fatalf("a launch without data flags was refused: %v", got.err)
		}
		if v := lookupEnv(got.env, "XDG_DATA_HOME"); v != "" && v != l.host {
			t.Errorf("XDG_DATA_HOME = %q without data flags, want the host's %q or none", v, l.host)
		}
	})

	t.Run("the data grant lifts only the protection of the shared data folder", func(t *testing.T) {
		l := newDataLayout(t)
		link := filepath.Join(t.TempDir(), "data-home")
		if err := os.Symlink(l.host, link); err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(l.root, "secret")
		g := &Grants{ProtectedPaths: []string{filepath.Join(link, "omac"), other}}
		g.grantData(l.own)
		if !slices.Equal(g.ProtectedPaths, []string{other}) {
			t.Errorf("protected paths = %v, want only %s", g.ProtectedPaths, other)
		}
	})

	t.Run("the next check refuses a parent folder replaced by a link", func(t *testing.T) {
		l := newDataLayout(t)
		g := &Grants{Workdir: l.workdir, AllowPaths: []string{l.workdir, l.own}, DataDir: l.own}
		if err := g.validateDataAccess(); err != nil {
			t.Fatalf("valid data grant refused: %v", err)
		}
		if err := os.Rename(filepath.Dir(l.own), filepath.Join(l.root, "moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Dir(l.sibling), filepath.Dir(l.own)); err != nil {
			t.Fatal(err)
		}
		if err := g.validateDataAccess(); err == nil {
			t.Fatal("a data folder redirected to another workdir passed the backend check")
		}
	})

	t.Run("seatbelt rules keep the checked data folder when it is swapped before they are written", func(t *testing.T) {
		l := newDataLayout(t)
		g := &Grants{Workdir: l.workdir, AllowPaths: []string{l.workdir, l.own}, DataDir: l.own}
		if err := g.validateDataAccess(); err != nil {
			t.Fatalf("valid data grant refused: %v", err)
		}
		if err := os.Remove(l.own); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(l.sibling, l.own); err != nil {
			t.Fatal(err)
		}
		sbpl := GenerateSBPL(g)
		for _, form := range pathForms(l.sibling) {
			if strings.Contains(sbpl, sbplQuote(form)) {
				t.Errorf("the rules name another workdir's data %s:\n%s", form, sbpl)
			}
		}
		if !strings.Contains(sbpl, "(allow file-write* (subpath "+sbplQuote(l.own)+"))") {
			t.Errorf("the rules lost the checked data folder %s:\n%s", l.own, sbpl)
		}
	})

	t.Run("seatbelt rules keep the data folder entry from being replaced", func(t *testing.T) {
		l := newDataLayout(t)
		g := &Grants{Workdir: l.workdir, AllowPaths: []string{l.workdir, l.own}, DataDir: l.own}
		if err := g.validateDataAccess(); err != nil {
			t.Fatalf("valid data grant refused: %v", err)
		}
		sbpl := GenerateSBPL(g)
		for _, form := range pathForms(l.own) {
			allow := strings.Index(sbpl, "(allow file-write* (subpath "+sbplQuote(form)+"))")
			deny := strings.Index(sbpl, "(deny file-write-unlink file-write-create (literal "+sbplQuote(form)+"))")
			if allow < 0 || deny < allow {
				t.Errorf("no deny on replacing %s after its write grant:\n%s", form, sbpl)
			}
		}
	})
}

func TestDataEnv(t *testing.T) {
	own := appdata.WorkdirDataDir("/h", "/projects/a")
	ownDB := own + "/opencode/opencode.db"
	isolated := func(inner ...string) *sandboxprofile.Flags {
		if len(inner) == 0 {
			inner = []string{"opencode"}
		}
		return &sandboxprofile.Flags{DataDir: own, DataDB: ownDB, DataWorkdir: "/projects/a", DataIsolated: true, InnerArgv: inner}
	}
	isolatedDB := func(db string) *sandboxprofile.Flags {
		f := isolated()
		f.DataDB = db
		return f
	}
	globalDB := func(db string) *sandboxprofile.Flags {
		return &sandboxprofile.Flags{DataDir: "/home/u/.local/share", DataDB: db, DataWorkdir: "/projects/a", InnerArgv: []string{"opencode"}}
	}
	global := globalDB("/home/u/.local/share/opencode/opencode.db")
	globalReview := globalDB("/home/u/.local/share/opencode/review.db")
	globalHome := globalDB(global.DataDB)
	globalHome.InnerArgv = []string{"env", "HOME=/other", "opencode"}
	cases := []struct {
		name    string
		f       *sandboxprofile.Flags
		env     []string
		wantErr string
	}{
		{name: "no data flags", f: &sandboxprofile.Flags{InnerArgv: []string{"opencode"}}, env: []string{"XDG_DATA_HOME=/anywhere"}},
		{name: "own data home", f: isolated(), env: []string{"HOME=/home/u", "XDG_DATA_HOME=" + own}},
		{name: "relative default database", f: isolated(), env: []string{"XDG_DATA_HOME=" + own, "OPENCODE_DB=opencode.db"}},
		{name: "absolute default database", f: isolated(), env: []string{"XDG_DATA_HOME=" + own, "OPENCODE_DB=" + ownDB}},
		{name: "data home removed by deny_vars", f: isolated(), env: []string{"HOME=/home/u"}, wantErr: "remove the entry that blocks it from environment.deny_vars"},
		{name: "other database", f: isolated(), env: []string{"XDG_DATA_HOME=" + own, "OPENCODE_DB=review.db"}, wantErr: "--data-scope global"},
		{name: "empty database", f: isolated(), env: []string{"XDG_DATA_HOME=" + own, "OPENCODE_DB="}, wantErr: "OPENCODE_DB"},
		{name: "in-memory database", f: isolated(), env: []string{"XDG_DATA_HOME=" + own, "OPENCODE_DB=:memory:"}, wantErr: "OPENCODE_DB"},
		{name: "wrapper moves the data home", f: isolated("env", "XDG_DATA_HOME=/elsewhere", "opencode"), env: []string{"XDG_DATA_HOME=" + own}, wantErr: "remove XDG_DATA_HOME=/elsewhere from inner_cmd"},
		{name: "wrapper picks another database", f: isolated("env", "A=1", "env", "OPENCODE_DB=/x/review.db", "opencode"), env: []string{"XDG_DATA_HOME=" + own}, wantErr: "/x/review.db"},
		{name: "wrapper option hides the environment", f: isolated("env", "-u", "XDG_DATA_HOME", "opencode"), env: []string{"XDG_DATA_HOME=" + own}, wantErr: "-u"},
		{name: "wrapper clears the environment", f: isolated("env", "-i", "opencode"), env: []string{"XDG_DATA_HOME=" + own}, wantErr: "option -i"},
		{name: "wrapper ends its options", f: isolated("env", "--", "opencode"), env: []string{"XDG_DATA_HOME=" + own}, wantErr: "option --"},
		{name: "wrapper by full path moves the data home", f: isolated("/usr/bin/env", "XDG_DATA_HOME=/elsewhere", "opencode"), env: []string{"XDG_DATA_HOME=" + own}, wantErr: "/elsewhere"},
		{name: "isolated launch with a database outside its folder", f: isolatedDB("/x/other.db"), env: []string{"XDG_DATA_HOME=" + own, "OPENCODE_DB=/x/other.db"}, wantErr: "/x/other.db"},
		{name: "wrapper repeats the own data home", f: isolated("env", "XDG_DATA_HOME="+own, "opencode"), env: []string{"XDG_DATA_HOME=" + own}},
		{name: "global host data home", f: global, env: []string{"XDG_DATA_HOME=/home/u/.local/share"}},
		{name: "global default data home", f: global, env: []string{"HOME=/home/u"}},
		{name: "global data home filtered to another home", f: global, env: []string{"HOME=/other"}, wantErr: "/other/.local/share"},
		{name: "global wrapper moves the home folder", f: globalHome, env: []string{"HOME=/home/u"}, wantErr: "remove HOME=/other from inner_cmd"},
		{name: "global chosen database reaches the agent", f: globalReview, env: []string{"HOME=/home/u", "OPENCODE_DB=review.db"}},
		{name: "global chosen database filtered out", f: globalReview, env: []string{"HOME=/home/u"}, wantErr: "/home/u/.local/share/opencode/opencode.db"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateDataEnv(tc.f, tc.env)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validateDataEnv: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validateDataEnv = %v, want an error naming %q", err, tc.wantErr)
			}
		})
	}

	t.Run("own state base", func(t *testing.T) {
		l := newDataLayout(t)
		hostState := filepath.Join(filepath.Dir(l.host), "host-state")
		for _, dir := range []string{"granted", "denied"} {
			for _, base := range []string{hostState, filepath.Join(l.own, "state")} {
				if err := os.MkdirAll(filepath.Join(base, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
		}
		t.Setenv("XDG_STATE_HOME", hostState)
		f := l.flags()
		f.DataState = true
		filesystem := map[string]any{"allow": []string{"$XDG_STATE_HOME/granted"}, "deny": []string{"$XDG_STATE_HOME/denied"}}
		got := launchData(t, l.workdir, filesystem, nil, f)
		if got.err != nil || !got.childStarted {
			t.Fatalf("launch refused: %v", got.err)
		}
		if v := lookupEnv(got.env, "XDG_STATE_HOME"); v != filepath.Join(l.own, "state") {
			t.Errorf("child XDG_STATE_HOME = %q", v)
		}
		if _, write := got.access(); !covered(filepath.Join(hostState, "granted"), write) {
			t.Errorf("the profile's grant left the host's state base: %v", write)
		}
		if !got.hidden(filepath.Join(hostState, "denied")) {
			t.Error("the profile's deny left the host's state base")
		}

		got = launchData(t, l.workdir, nil, map[string]any{"deny_vars": []string{"XDG_STATE_HOME"}}, f)
		if got.err == nil || got.childStarted {
			t.Error("launched an agent that does not get its state base")
		}
	})

	t.Run("final values after the profile", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			environment map[string]any
			hostDB      string
			inner       []string
			refused     bool
		}{
			{name: "deny_vars removes the data home", environment: map[string]any{"allow_vars": []string{"PATH", "HOME"}, "deny_vars": []string{"XDG_*"}}, refused: true},
			{name: "changed profile passes another database", environment: map[string]any{"allow_vars": []string{"PATH", "HOME", "OPENCODE_DB"}}, hostDB: "review.db", refused: true},
			{name: "filtered host database is no conflict", hostDB: "review.db"},
			{name: "wrapper before the program", inner: []string{"env", "XDG_DATA_HOME=/elsewhere", "true"}, refused: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				l := newDataLayout(t)
				t.Setenv("OPENCODE_DB", tc.hostDB)
				if tc.hostDB == "" {
					os.Unsetenv("OPENCODE_DB")
				}
				got := launchData(t, l.workdir, nil, tc.environment, l.flags(tc.inner...))
				if tc.refused {
					if got.err == nil || got.childStarted {
						t.Fatal("conflicting environment reached the agent")
					}
					return
				}
				if got.err != nil || !got.childStarted {
					t.Fatalf("launch refused: %v", got.err)
				}
				if v := lookupEnv(got.env, "XDG_DATA_HOME"); v != l.own {
					t.Errorf("child XDG_DATA_HOME = %q, want %q", v, l.own)
				}
				if slices.ContainsFunc(got.env, func(kv string) bool { return strings.HasPrefix(kv, "OPENCODE_DB=") }) {
					t.Errorf("filtered OPENCODE_DB reached the child: %v", got.env)
				}
			})
		}
	})

	t.Run("tools find their readable host installations", func(t *testing.T) {
		for _, tool := range []struct{ env, dir, private string }{
			{"UV_PYTHON_INSTALL_DIR", "uv/python", "uv/auth"},
			{"MISE_DATA_DIR", "mise", "opencode"},
		} {
			for _, tc := range []struct {
				name            string
				readable        bool
				userDir         string
				allowed, denied bool
				hidden          bool
				want            func(l dataLayout) string
			}{
				{name: "granted", readable: true, want: func(l dataLayout) string { return filepath.Join(l.host, tool.dir) }},
				{name: "control profile without the grant"},
				{name: "user setting wins", readable: true, userDir: "/opt/tools", allowed: true, want: func(dataLayout) string { return "/opt/tools" }},
				{name: "user setting that does not reach the agent", readable: true, userDir: "/opt/tools", want: func(l dataLayout) string { return filepath.Join(l.host, tool.dir) }},
				{name: "filesystem deny wins", readable: true, hidden: true},
				{name: "deny_vars wins", readable: true, denied: true},
				{name: "deny_vars removes the user's value and the fallback alike", readable: true, userDir: "/opt/tools", allowed: true, denied: true},
			} {
				t.Run(tool.env+"/"+tc.name, func(t *testing.T) {
					l := newDataLayout(t)
					installs := filepath.Join(l.host, tool.dir)
					private := filepath.Join(l.host, tool.private)
					for _, dir := range []string{installs, private} {
						if err := os.MkdirAll(dir, 0o700); err != nil {
							t.Fatal(err)
						}
					}
					var filesystem map[string]any
					if tc.readable {
						filesystem = map[string]any{"read": []string{installs}}
					}
					if tc.hidden {
						filesystem["deny"] = []string{installs}
					}
					allow := []string{"PATH", "HOME"}
					if tc.allowed {
						allow = append(allow, tool.env)
					}
					environment := map[string]any{"allow_vars": allow}
					if tc.denied {
						environment["deny_vars"] = []string{tool.env}
					}
					t.Setenv(tool.env, tc.userDir)
					got := launchData(t, l.workdir, filesystem, environment, l.flags())
					if got.err != nil || !got.childStarted {
						t.Fatalf("launch refused: %v", got.err)
					}
					want := ""
					if tc.want != nil {
						want = tc.want(l)
					}
					if v := lookupEnv(got.env, tool.env); v != want {
						t.Errorf("%s = %q, want %q", tool.env, v, want)
					}
					if read, _ := got.access(); covered(private, read) {
						t.Errorf("%s became readable", private)
					}
				})
			}
		}
	})
}
