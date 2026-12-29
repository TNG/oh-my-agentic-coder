package appdata

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

const defaultDB = "opencode.db"

func ptr(s string) *string { return &s }

// nativeOpenCode is a launch in omac's sandbox by a user who chose the workdir
// scope in the config.
func nativeOpenCode(workdir, hostData string) Input {
	return Input{Workdir: workdir, HostData: hostData, DefaultDB: defaultDB, User: ptr("workdir"), CanIsolate: true, OpenCode: true}
}

func TestResolveDataSource(t *testing.T) {
	hostData := t.TempDir()
	root := pathutil.Canonical(t.TempDir())
	repoA := filepath.Join(root, "A")
	repoB := filepath.Join(root, "B")
	worktree := filepath.Join(root, "A-feature")
	noGit := filepath.Join(root, "plain")
	for _, dir := range []string{filepath.Join(repoA, ".git", "x"), filepath.Join(repoA, "sub"), repoB, worktree, noGit} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: "+filepath.Join(repoA, ".git", "worktrees", "A-feature")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "link-to-A")
	if err := os.Symlink(repoA, alias); err != nil {
		t.Fatal(err)
	}

	resolve := func(in Input) Source {
		t.Helper()
		src, err := Resolve(in)
		if err != nil {
			t.Fatalf("Resolve(%+v): %v", in, err)
		}
		return src
	}

	a := resolve(nativeOpenCode(repoA, hostData))
	b := resolve(nativeOpenCode(repoB, hostData))
	reopened := resolve(nativeOpenCode(pathutil.Canonical(alias), hostData))
	globalIn := nativeOpenCode(repoA, hostData)
	globalIn.Flag = ptr("global")
	global := resolve(globalIn)
	if a.Dir == b.Dir || a != reopened || global.Dir != hostData {
		t.Fatal(a, b, reopened, global)
	}

	dirA := isolatedDir(hostData, repoA)
	wantA := Source{Dir: dirA, DBPath: filepath.Join(dirA, "opencode", defaultDB), ReaderRoot: dirA, Isolated: true}
	if HostDataOf(dirA) != hostData || SharedDir(dirA) != filepath.Join(hostData, "omac") {
		t.Errorf("%s taken apart as %s and %s", dirA, HostDataOf(dirA), SharedDir(dirA))
	}
	if a != wantA {
		t.Errorf("workdir A = %+v, want %+v", a, wantA)
	}
	wantGlobal := Source{Dir: hostData, DBPath: filepath.Join(hostData, "opencode", defaultDB), ReaderRoot: filepath.Join(hostData, "opencode")}
	if global != wantGlobal {
		t.Errorf("global = %+v, want %+v", global, wantGlobal)
	}

	for name, dir := range map[string]string{
		"subfolder":          filepath.Join(repoA, "sub"),
		"second worktree":    worktree,
		"folder without git": noGit,
	} {
		if got := resolve(nativeOpenCode(dir, hostData)); got.Dir == a.Dir || !got.Isolated {
			t.Errorf("%s shares A's data or is not isolated: %+v", name, got)
		}
	}

	precedence := []struct {
		name       string
		flag, user *string
		isolated   bool
	}{
		{name: "default"},
		{name: "user global", user: ptr("global")},
		{name: "user workdir", user: ptr("workdir"), isolated: true},
		{name: "flag workdir", flag: ptr("workdir"), isolated: true},
		{name: "flag over user", flag: ptr("workdir"), user: ptr("global"), isolated: true},
		{name: "flag global over user workdir", flag: ptr("global"), user: ptr("workdir")},
	}
	for _, tc := range precedence {
		in := nativeOpenCode(repoA, hostData)
		in.Flag, in.User = tc.flag, tc.user
		if got := resolve(in); got.Isolated != tc.isolated {
			t.Errorf("%s: isolated = %v, want %v", tc.name, got.Isolated, tc.isolated)
		}
	}
	for _, bad := range []Input{
		{Flag: ptr("")}, {Flag: ptr("shared")}, {User: ptr("shared")},
	} {
		in := nativeOpenCode(repoA, hostData)
		in.Flag, in.User = bad.Flag, bad.User
		if _, err := Resolve(in); err == nil {
			t.Errorf("accepted flag %v user %v", scope(bad.Flag), scope(bad.User))
		}
	}

	notNative := nativeOpenCode(repoA, hostData)
	notNative.CanIsolate, notNative.User = false, nil
	if got := resolve(notNative); got != wantGlobal {
		t.Errorf("non-native default = %+v, want %+v", got, wantGlobal)
	}
	notNative.Flag = ptr("global")
	if got := resolve(notNative); got != wantGlobal {
		t.Errorf("non-native global = %+v, want %+v", got, wantGlobal)
	}
	for _, explicit := range []Input{{Flag: ptr("workdir")}, {User: ptr("workdir")}} {
		in := notNative
		in.Flag, in.User = explicit.Flag, explicit.User
		source := "--data-scope workdir is"
		if in.Flag == nil {
			source = "data.scope: workdir in your user config is"
		}
		if _, err := Resolve(in); err == nil || !strings.Contains(err.Error(), source) {
			t.Errorf("non-native launch with explicit workdir (flag %v, user %v): %v, want a refusal naming %q", scope(in.Flag), scope(in.User), err, source)
		}
	}

	otherAgent := nativeOpenCode(repoA, hostData)
	otherAgent.OpenCode = false
	otherAgent.OpenCodeDB = ptr("review.db")
	if got := resolve(otherAgent); got != (Source{Dir: a.Dir, Isolated: true}) {
		t.Errorf("non-OpenCode agent = %+v, want only Dir %s", got, a.Dir)
	}

	for _, in := range []Input{
		{Workdir: "rel", HostData: hostData, CanIsolate: true},
		{Workdir: repoA, HostData: "rel", CanIsolate: true},
		{Workdir: repoA + "/", HostData: hostData, CanIsolate: true},
		{Workdir: filepath.Join(root, "x") + "/../A", HostData: hostData, CanIsolate: true},
		{Workdir: repoA, HostData: hostData + "/", CanIsolate: true},
	} {
		if _, err := Resolve(in); err == nil {
			t.Errorf("accepted a relative or unclean path in %+v", in)
		}
	}

}

// TestResolveOpenCodeDatabase covers which OPENCODE_DB value reaching the
// service is accepted per scope, and which file the host-side reader opens.
func TestResolveOpenCodeDatabase(t *testing.T) {
	const hostData = "/home/u/.local/share"
	const workdir = "/projects/A"
	isolated := isolatedDir(hostData, workdir)
	isolatedDB := filepath.Join(isolated, "opencode", defaultDB)
	hostOpenCode := filepath.Join(hostData, "opencode")

	isolatedDefault := Source{Dir: isolated, DBPath: isolatedDB, ReaderRoot: isolated, Isolated: true}
	conflict := []string{"XDG_DATA_HOME", "--data-scope global"}
	unknownChannel := []string{"cannot tell which database"}

	cases := []struct {
		name      string
		db        *string
		defaultDB *string
		scope     string
		want      Source
		wantErr   []string
	}{
		{name: "workdir, unset", scope: "workdir", want: isolatedDefault},
		{name: "workdir, default name", db: ptr(defaultDB), scope: "workdir", want: isolatedDefault},
		{name: "workdir, default name with ./", db: ptr("./" + defaultDB), scope: "workdir", want: isolatedDefault},
		{name: "workdir, default name through ..", db: ptr("../opencode/" + defaultDB), scope: "workdir", want: isolatedDefault},
		{name: "workdir, absolute default", db: ptr(isolatedDB), scope: "workdir", want: isolatedDefault},
		{name: "workdir, other relative", db: ptr("review.db"), scope: "workdir", wantErr: conflict},
		{name: "workdir, percent-encoded default is another file", db: ptr("opencode%2Edb"), scope: "workdir", wantErr: conflict},
		{name: "workdir, host default", db: ptr(filepath.Join(hostOpenCode, defaultDB)), scope: "workdir", wantErr: conflict},
		{name: "workdir, empty", db: ptr(""), scope: "workdir", wantErr: conflict},
		{name: "workdir, in memory", db: ptr(":memory:"), scope: "workdir", wantErr: conflict},
		{name: "workdir, other channel's default", db: ptr(defaultDB), defaultDB: ptr("opencode-dev.db"), scope: "workdir", wantErr: conflict},
		{name: "workdir, channel default", defaultDB: ptr("opencode-dev.db"), scope: "workdir",
			want: Source{Dir: isolated, DBPath: filepath.Join(isolated, "opencode", "opencode-dev.db"), ReaderRoot: isolated, Isolated: true}},
		{name: "workdir, unknown channel", defaultDB: ptr(""), scope: "workdir", wantErr: unknownChannel},
		{name: "workdir, unknown channel with its own database named", db: ptr(defaultDB), defaultDB: ptr(""), scope: "workdir", wantErr: unknownChannel},
		{name: "workdir, path as default name", defaultDB: ptr("../" + defaultDB), scope: "workdir", wantErr: unknownChannel},
		{name: "workdir, parent as default name", defaultDB: ptr(".."), scope: "workdir", wantErr: unknownChannel},

		{name: "global, unset", scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostOpenCode, defaultDB), ReaderRoot: hostOpenCode}},
		{name: "global, default name", db: ptr(defaultDB), scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostOpenCode, defaultDB), ReaderRoot: hostOpenCode}},
		{name: "global, relative to the OpenCode folder", db: ptr("review.db"), scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostOpenCode, "review.db"), ReaderRoot: hostOpenCode}},
		{name: "global, relative outside the OpenCode folder", db: ptr("../dbs/review.db"), scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostData, "dbs", "review.db"), ReaderRoot: filepath.Join(hostData, "dbs")}},
		{name: "global, absolute", db: ptr("/srv/db/review.db"), scope: "global", want: Source{Dir: hostData, DBPath: "/srv/db/review.db", ReaderRoot: "/srv/db"}},
		{name: "global, URL-like name is a file name", db: ptr("file:review.db?mode=ro"), scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostOpenCode, "file:review.db?mode=ro"), ReaderRoot: hostOpenCode}},
		{name: "global, empty is not the default file", db: ptr(""), scope: "global", want: Source{Dir: hostData}},
		{name: "global, in memory", db: ptr(":memory:"), scope: "global", want: Source{Dir: hostData}},
		{name: "global, space in name", db: ptr("my review.db"), scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostOpenCode, "my review.db"), ReaderRoot: hostOpenCode}},
		{name: "global, # in name", db: ptr("review#1.db"), scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostOpenCode, "review#1.db"), ReaderRoot: hostOpenCode}},
		{name: "global, % in name", db: ptr("review%201.db"), scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostOpenCode, "review%201.db"), ReaderRoot: hostOpenCode}},
		{name: "global, channel default", defaultDB: ptr("opencode-dev.db"), scope: "global", want: Source{Dir: hostData, DBPath: filepath.Join(hostOpenCode, "opencode-dev.db"), ReaderRoot: hostOpenCode}},
		{name: "global, unknown channel", defaultDB: ptr(""), scope: "global", want: Source{Dir: hostData, DBUnknown: true}},
		{name: "global, unknown channel with the database named", db: ptr("/srv/db/review.db"), defaultDB: ptr(""), scope: "global", want: Source{Dir: hostData, DBPath: "/srv/db/review.db", ReaderRoot: "/srv/db"}},
		{name: "global, path as default name", defaultDB: ptr("sub/" + defaultDB), scope: "global", want: Source{Dir: hostData, DBUnknown: true}},
		{name: "global, dot as default name", defaultDB: ptr("."), scope: "global", want: Source{Dir: hostData, DBUnknown: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := nativeOpenCode(workdir, hostData)
			in.Flag = ptr(tc.scope)
			in.OpenCodeDB = tc.db
			if tc.defaultDB != nil {
				in.DefaultDB = *tc.defaultDB
			}
			got, err := Resolve(in)
			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf("accepted a different database: %+v", got)
				}
				for _, text := range tc.wantErr {
					if !strings.Contains(err.Error(), text) {
						t.Errorf("error does not mention %q: %v", text, err)
					}
				}
				if unknown := slices.Equal(tc.wantErr, unknownChannel); errors.Is(err, ErrUnknownDefaultDB) != unknown {
					t.Errorf("errors.Is(%v, ErrUnknownDefaultDB) = %v, want %v", err, !unknown, unknown)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got != tc.want {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func isolatedDir(hostData, workdir string) string {
	sum := sha256.Sum256([]byte(workdir))
	return filepath.Join(hostData, "omac", "workdirs", hex.EncodeToString(sum[:]), "data")
}

func scope(s *string) string {
	if s == nil {
		return "unset"
	}
	return *s
}

func TestHostDataBase(t *testing.T) {
	for _, tc := range []struct {
		xdg, home, want string
	}{
		{xdg: "/data/", home: "/home/u", want: "/data"},
		{home: "/home/u", want: "/home/u/.local/share"},
		{xdg: "data", home: "/home/u"},
		{xdg: "data"},
		{},
	} {
		env := map[string]string{"XDG_DATA_HOME": tc.xdg, "HOME": tc.home}
		got, err := HostDataBase(func(key string) string { return env[key] })
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("HostDataBase(XDG_DATA_HOME=%q, HOME=%q) = %q, %v; want %q", tc.xdg, tc.home, got, err, tc.want)
		}
	}
}
