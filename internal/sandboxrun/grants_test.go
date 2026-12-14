package sandboxrun

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestResolveGrantsWorkdirLevels(t *testing.T) {
	wd := t.TempDir()
	cases := map[string]func(*Grants) []string{
		sandboxprofile.AccessRead:      func(g *Grants) []string { return g.ReadPaths },
		sandboxprofile.AccessWrite:     func(g *Grants) []string { return g.WritePaths },
		sandboxprofile.AccessReadWrite: func(g *Grants) []string { return g.AllowPaths },
	}
	for access, pick := range cases {
		p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: access}}
		g, err := ResolveGrants(p, wd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(pick(g), wd) {
			t.Errorf("access=%s: workdir not in expected grant list", access)
		}
	}
	// none: workdir in no list.
	p := &sandboxprofile.Profile{}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]string{g.ReadPaths, g.WritePaths, g.AllowPaths} {
		if slices.Contains(list, wd) {
			t.Error("access=none: workdir must not be granted")
		}
	}
}

func TestResolveGrantsBaselineIncluded(t *testing.T) {
	g, err := ResolveGrants(&sandboxprofile.Profile{}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The baseline must not grant the shared host /tmp write: each sandbox
	// gets a private tmpfs instead (see TestSecurityBaselineDoesNotGrantHostTmp).
	for _, p := range g.WritePaths {
		if p == "/tmp" || p == "/private/tmp" {
			t.Errorf("baseline should not write-grant shared host tmp %s: %v", p, g.WritePaths)
		}
	}
	// Protected paths populated even with an empty profile.
	hasSSH := false
	for _, p := range g.ProtectedPaths {
		if strings.HasSuffix(p, "/.ssh") {
			hasSSH = true
		}
	}
	if !hasSSH {
		t.Errorf("protected paths missing ~/.ssh: %d entries", len(g.ProtectedPaths))
	}
	// Docker socket must be masked even under a broad grant (defense in
	// depth for the container-escape vector: a covered docker.sock
	// gives root-equivalent host access).
	hasDockerSock := false
	for _, p := range g.ProtectedPaths {
		if strings.HasSuffix(p, "docker.sock") {
			hasDockerSock = true
		}
	}
	if !hasDockerSock {
		t.Errorf("protected paths missing docker.sock: %v", g.ProtectedPaths)
	}
}

// TestResolveGrantsKeepsDarwinAuditDirProtectedUnderHomeGrant asserts that
// the audit trail's macOS default directory stays a protected path when the
// whole home is granted read-write: ~/Library/Logs/omac is where the trail
// lives without an XDG_STATE_HOME redirect. The entry closes that path under
// the grant; on macOS a grant over an ancestor (for example ~/Library) can
// still rename ~/Library/Logs and move the trail out of the deny (see
// docs/security.md#filesystem), so this test pins the protected-list entry,
// not immunity to an ancestor rename. The grants layer is where the rule
// lands (the sandbox builders deny every ProtectedPaths entry regardless of
// grants); the Keychains integration test exercises that emission end-to-end.
func TestResolveGrantsKeepsDarwinAuditDirProtectedUnderHomeGrant(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the audit trail's ~/Library/Logs/omac default is darwin-only; elsewhere the trail lives in the protected state dir")
	}
	home := stagedHome(t)
	if err := os.MkdirAll(filepath.Join(home, "Library", "Logs", "omac", "audit"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Allow: []string{home}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	auditDir := filepath.Join(home, "Library", "Logs", "omac")
	if !slices.Contains(g.ProtectedPaths, auditDir) {
		t.Errorf("a read-write grant over the home must keep the audit dir in the protected paths: %s is missing from %v", auditDir, g.ProtectedPaths)
	}
}

func TestResolveGrantsOverrideDeny(t *testing.T) {
	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			OverrideDeny: []string{"~/.git-credentials"},
		},
	}
	g, err := ResolveGrants(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, prot := range g.ProtectedPaths {
		if strings.HasSuffix(prot, "/.git-credentials") {
			t.Error("override_deny hole not punched")
		}
	}
	// Other protected entries survive.
	found := false
	for _, prot := range g.ProtectedPaths {
		if strings.HasSuffix(prot, "/.netrc") {
			found = true
		}
	}
	if !found {
		t.Error("unrelated protected paths must remain")
	}
}

func TestResolveGrantsDetectsUnixSockets(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "bridge.sock")
	// Create a real unix socket.
	l, err := listenUnix(sock)
	if err != nil {
		t.Skipf("cannot create unix socket: %v", err)
	}
	defer l.Close()

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{Allow: []string{sock}},
	}
	g, err := ResolveGrants(p, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.UnixSockets, sock) {
		t.Errorf("unix socket not detected: %v", g.UnixSockets)
	}
}

func TestResolveGrantsUnixSocketDir(t *testing.T) {
	dir := t.TempDir() // stands in for the daemon socket dir
	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{AllowUnixDir: []string{dir}},
	}
	g, err := ResolveGrants(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.UnixSocketDirs, dir) {
		t.Errorf("AllowUnixDir not resolved into UnixSocketDirs: %v", g.UnixSocketDirs)
	}
	// File access must come along so the socket files can be opened.
	if !slices.Contains(g.AllowPaths, dir) {
		t.Errorf("AllowUnixDir must also grant file access: %v", g.AllowPaths)
	}
}

// The grant must survive even when the dir does not exist at launch: the
// daemon may create it later and Seatbelt matches subpaths at syscall time.
// (Contrast --allow / --read, which existence-filter their paths.)
func TestResolveGrantsUnixSocketDirNonexistent(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "cc-daemon-502")
	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{AllowUnixDir: []string{missing}},
	}
	g, err := ResolveGrants(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.UnixSocketDirs, missing) {
		t.Errorf("nonexistent unix dir must still be granted: %v", g.UnixSocketDirs)
	}
}

func TestResolveGrantsSkipsMissingProfilePaths(t *testing.T) {
	var notices strings.Builder
	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read: []string{filepath.Join(t.TempDir(), "missing")},
		},
	}
	if _, err := ResolveGrants(p, t.TempDir(), &notices); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notices.String(), "skipping nonexistent path") {
		t.Errorf("notice missing: %q", notices.String())
	}
}

func TestResolveGrantsDeduplicates(t *testing.T) {
	dir := t.TempDir()
	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{Read: []string{dir, dir}},
	}
	g, err := ResolveGrants(p, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, r := range g.ReadPaths {
		if r == dir {
			count++
		}
	}
	if count != 1 {
		t.Errorf("dir appears %d times", count)
	}
}

func listenUnix(path string) (interface{ Close() error }, error) {
	return net.Listen("unix", path)
}

// makeLinkedWorktree builds a minimal linked-worktree layout mirroring
// `git worktree add`: .git is a "gitdir: <admin>" file, and <admin>/commondir
// points back at the shared common dir.
func makeLinkedWorktree(t *testing.T) (workdir, common string) {
	t.Helper()
	base := t.TempDir()
	common = filepath.Join(base, "repo", ".git")
	admin := filepath.Join(common, "worktrees", "wt")
	for _, d := range []string{
		filepath.Join(common, "objects"),
		filepath.Join(common, "refs"),
		filepath.Join(common, "logs"),
		filepath.Join(common, "info"),
		filepath.Join(common, "hooks"),
		admin,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(common, "config"))
	writeFile(t, filepath.Join(common, "packed-refs"))
	// commondir is relative to the admin dir, as git writes it.
	if err := os.WriteFile(filepath.Join(admin, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	workdir = filepath.Join(base, "wt")
	if err := os.MkdirAll(workdir, 0o755); err != nil {
		t.Fatal(err)
	}
	dotgit := filepath.Join(workdir, ".git")
	if err := os.WriteFile(dotgit, []byte("gitdir: "+admin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// gitdir back-pointer: <admin>/gitdir -> <workdir>/.git (as git writes it).
	if err := os.WriteFile(filepath.Join(admin, "gitdir"), []byte(dotgit+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return workdir, common
}

func TestResolveGrantsLinkedWorktreeReadWrite(t *testing.T) {
	wd, common := makeLinkedWorktree(t)
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The subdirs git add/commit actually write are read+write.
	for _, sub := range []string{"objects", "refs", "logs", filepath.Join("worktrees", "wt")} {
		want := filepath.Join(common, sub)
		if !slices.Contains(g.AllowPaths, want) {
			t.Errorf("allow missing %s: %v", want, g.AllowPaths)
		}
	}
	// config/info/packed-refs are read-only (blocks core.hooksPath/credential.helper
	// mutation; add/commit only writes loose refs, never packed-refs).
	for _, sub := range []string{"config", "info", "packed-refs"} {
		want := filepath.Join(common, sub)
		if !slices.Contains(g.ReadPaths, want) {
			t.Errorf("read missing %s: %v", want, g.ReadPaths)
		}
		if slices.Contains(g.AllowPaths, want) {
			t.Errorf("%s must not be writable", want)
		}
	}
	// hooks: readable+runnable, never writable, never hard-denied.
	hooks := filepath.Join(common, "hooks")
	if !slices.Contains(g.ReadPaths, hooks) {
		t.Errorf("hooks must be readable: %v", g.ReadPaths)
	}
	if slices.Contains(g.AllowPaths, hooks) || slices.Contains(g.WritePaths, hooks) {
		t.Errorf("hooks must not be writable: allow=%v write=%v", g.AllowPaths, g.WritePaths)
	}
	if slices.Contains(g.ProtectedPaths, hooks) {
		t.Errorf("hooks must not be hard-denied: %v", g.ProtectedPaths)
	}
}

func TestResolveGrantsLinkedWorktreeReadOnly(t *testing.T) {
	wd, common := makeLinkedWorktree(t)
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessRead}}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Read-only workdir: git read ops still need the common dir.
	for _, sub := range []string{"objects", "refs", "logs", "config", "info", "packed-refs", filepath.Join("worktrees", "wt")} {
		want := filepath.Join(common, sub)
		if !slices.Contains(g.ReadPaths, want) {
			t.Errorf("read missing %s: %v", want, g.ReadPaths)
		}
	}
	for _, ap := range g.AllowPaths {
		if strings.HasPrefix(ap, common) {
			t.Errorf("read-only workdir must not grant writes under common: %s", ap)
		}
	}
}

func TestResolveGrantsPlainCloneNoWorktreeGrants(t *testing.T) {
	wd := t.TempDir()
	// Plain clone: .git is a directory inside the workdir, already covered.
	if err := os.MkdirAll(filepath.Join(wd, ".git", "objects"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ap := range g.AllowPaths {
		if ap != wd {
			t.Errorf("plain clone must not add extra allow grants, got %s", ap)
		}
	}
}

// TestResolveGrantsRealGitWorktreePipeline drives resolve -> backend-generation
// against a real `git worktree add`, catching any drift from git's actual
// .git/commondir format. (A live sandbox-exec/bwrap launch can't run here, so
// this is the end-to-end check below the process boundary.)
func TestResolveGrantsRealGitWorktreePipeline(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	base := t.TempDir()
	mainRepo := filepath.Join(base, "main")
	testGitRun(t, base, "init", "-q", mainRepo)
	writeFile(t, filepath.Join(mainRepo, "a.txt"))
	testGitRun(t, mainRepo, "add", "a.txt")
	testGitRun(t, mainRepo, "commit", "-qm", "init")
	wt := filepath.Join(base, "wt")
	testGitRun(t, mainRepo, "worktree", "add", "-q", wt, "-b", "feature")

	// git writes canonical paths; ResolveGrants canonicalizes grants too,
	// so compare against the resolved common dir (/var -> /private/var on macOS).
	common := filepath.Join(mainRepo, ".git")
	if resolved, rerr := filepath.EvalSymlinks(common); rerr == nil {
		common = resolved
	}
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	g, err := ResolveGrants(p, wt, nil)
	if err != nil {
		t.Fatal(err)
	}

	admin := filepath.Join(common, "worktrees", "wt")
	for _, want := range []string{
		filepath.Join(common, "objects"),
		filepath.Join(common, "refs"),
		filepath.Join(common, "logs"),
		admin,
	} {
		if !slices.Contains(g.AllowPaths, want) {
			t.Errorf("allow missing %s: %v", want, g.AllowPaths)
		}
	}
	if !slices.Contains(g.ReadPaths, filepath.Join(common, "config")) {
		t.Errorf("read missing config: %v", g.ReadPaths)
	}
	if !slices.Contains(g.ReadPaths, filepath.Join(common, "hooks")) {
		t.Errorf("hooks must be readable: %v", g.ReadPaths)
	}
	if slices.Contains(g.ProtectedPaths, filepath.Join(common, "hooks")) {
		t.Errorf("hooks must not be hard-denied: %v", g.ProtectedPaths)
	}

	// macOS backend: objects rw, config read-only, hooks read-only.
	sbpl := GenerateSBPL(g)
	objects := filepath.Join(common, "objects")
	if !strings.Contains(sbpl, "(allow file-write* (subpath \""+objects+"\"))") {
		t.Errorf("SBPL missing write allow for objects:\n%s", sbpl)
	}
	config := filepath.Join(common, "config")
	if strings.Contains(sbpl, "(allow file-write* (subpath \""+config+"\"))") {
		t.Errorf("SBPL must not allow writing config")
	}
	hooks := filepath.Join(common, "hooks")
	if !strings.Contains(sbpl, "(allow file-read* (subpath \""+hooks+"\"))") {
		t.Errorf("SBPL missing hooks read allow:\n%s", sbpl)
	}
	if strings.Contains(sbpl, "(allow file-write* (subpath \""+hooks+"\"))") {
		t.Errorf("SBPL must not allow writing hooks:\n%s", sbpl)
	}
	if strings.Contains(sbpl, "(deny file-read* (subpath \""+hooks+"\"))") {
		t.Errorf("SBPL must not deny reading hooks (read-only, not hard-deny):\n%s", sbpl)
	}

	// Linux backend: objects bound rw (--bind), config read-only (--ro-bind).
	argv, err := BuildBwrapArgv(g, []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "--bind "+objects+" "+objects) {
		t.Errorf("bwrap argv missing rw bind for objects:\n%s", joined)
	}
	if !strings.Contains(joined, "--ro-bind "+config+" "+config) {
		t.Errorf("bwrap argv missing ro bind for config:\n%s", joined)
	}
	if !strings.Contains(joined, "--ro-bind "+hooks+" "+hooks) {
		t.Errorf("bwrap argv missing ro bind for hooks:\n%s", joined)
	}
}

// TestResolveGrantsWorktreeHooksRunnableNotWritable pins the hooks policy
// (readable+runnable, never writable, never hard-denied) at both access levels.
func TestResolveGrantsWorktreeHooksRunnableNotWritable(t *testing.T) {
	wd, common := makeLinkedWorktree(t)
	hooks := filepath.Join(common, "hooks")
	for _, access := range []string{sandboxprofile.AccessReadWrite, sandboxprofile.AccessRead} {
		p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: access}}
		g, err := ResolveGrants(p, wd, nil)
		if err != nil {
			t.Fatalf("access %s: %v", access, err)
		}
		if !slices.Contains(g.ReadPaths, hooks) {
			t.Errorf("access %s: hooks must be readable: %v", access, g.ReadPaths)
		}
		if slices.Contains(g.AllowPaths, hooks) || slices.Contains(g.WritePaths, hooks) {
			t.Errorf("access %s: hooks must not be writable (allow=%v write=%v)", access, g.AllowPaths, g.WritePaths)
		}
		if slices.Contains(g.ProtectedPaths, hooks) {
			t.Errorf("access %s: hooks must not be hard-denied: %v", access, g.ProtectedPaths)
		}
	}
}

// TestResolveGrantsWorktreeHooksSymlinkEscape guards the hooks READ grant:
// a planted `hooks -> <secret>` symlink must be dropped by containment,
// not canonicalized into a read of the target.
func TestResolveGrantsWorktreeHooksSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	secret := filepath.Join(base, "secret")
	if err := os.MkdirAll(secret, 0o755); err != nil {
		t.Fatal(err)
	}
	secretResolved, err := filepath.EvalSymlinks(secret)
	if err != nil {
		t.Fatal(err)
	}
	common := filepath.Join(base, "repo", ".git")
	admin := filepath.Join(common, "worktrees", "wt")
	if err := os.MkdirAll(admin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, real := range []string{"objects", "refs", "logs", "info"} {
		if err := os.MkdirAll(filepath.Join(common, real), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(common, "config"))
	if err := os.WriteFile(filepath.Join(admin, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The poisoned entry: hooks symlinked at the secret dir.
	if err := os.Symlink(secret, filepath.Join(common, "hooks")); err != nil {
		t.Fatal(err)
	}
	wd := filepath.Join(base, "wt")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	dotgit := filepath.Join(wd, ".git")
	if err := os.WriteFile(dotgit, []byte("gitdir: "+admin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Back-pointer required by the worktree check introduced to fix #44.
	if err := os.WriteFile(filepath.Join(admin, "gitdir"), []byte(dotgit+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Control: legitimate subdirs (objects/refs) must still be granted so the
	// test is not trivially passing because all grants were suppressed.
	hasObjects := false
	for _, gp := range append(g.ReadPaths, g.AllowPaths...) {
		if strings.HasSuffix(gp, "/objects") {
			hasObjects = true
		}
	}
	if !hasObjects {
		t.Fatalf("control: no grant for objects dir — worktree grants were suppressed entirely, not just the hooks symlink escape")
	}
	for _, list := range [][]string{g.ReadPaths, g.WritePaths, g.AllowPaths} {
		for _, gp := range list {
			resolved, rerr := filepath.EvalSymlinks(gp)
			if rerr != nil {
				continue
			}
			if resolved == secretResolved || strings.HasPrefix(resolved, secretResolved+string(filepath.Separator)) {
				t.Errorf("ESCAPE: grant %s resolves into the secret dir %s via hooks symlink", gp, secretResolved)
			}
		}
	}
}

// TestResolveGrantsWorktreeRejectsSymlinkEscape guards the sandbox boundary:
// grant paths derive from in-workdir files a prior sandboxed session could
// tamper with, and backends symlink-canonicalize every grant. A planted
// symlink under the common dir (e.g. objects -> secret) must NOT widen any
// grant to the target.
func TestResolveGrantsWorktreeRejectsSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	secret := filepath.Join(base, "secret")
	if err := os.MkdirAll(secret, 0o755); err != nil {
		t.Fatal(err)
	}
	secretResolved, err := filepath.EvalSymlinks(secret)
	if err != nil {
		t.Fatal(err)
	}

	// Attacker-controlled common dir with git's structural shape.
	common := filepath.Join(base, "evil", ".git")
	admin := filepath.Join(common, "worktrees", "wt")
	if err := os.MkdirAll(admin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, real := range []string{"logs", "info"} {
		if err := os.MkdirAll(filepath.Join(common, real), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(common, "config"))
	if err := os.WriteFile(filepath.Join(admin, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The poisoned entries: objects/refs symlinked at the secret dir.
	if err := os.Symlink(secret, filepath.Join(common, "objects")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(common, "refs")); err != nil {
		t.Fatal(err)
	}

	wd := filepath.Join(base, "wt")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wd, ".git"), []byte("gitdir: "+admin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}

	// No grant — nor its symlink-resolved form (what kernel rules use) —
	// may reach the secret dir.
	for _, list := range [][]string{g.ReadPaths, g.WritePaths, g.AllowPaths} {
		for _, gp := range list {
			resolved, rerr := filepath.EvalSymlinks(gp)
			if rerr != nil {
				continue
			}
			if resolved == secretResolved || strings.HasPrefix(resolved, secretResolved+string(filepath.Separator)) {
				t.Errorf("ESCAPE: grant %s resolves into the secret dir %s", gp, secretResolved)
			}
		}
	}
}

// TestResolveGrantsWorktreeRejectsSpoofedCommondir: a commondir violating
// git's <common>/worktrees/<name> invariant yields no worktree grants.
func TestResolveGrantsWorktreeRejectsSpoofedCommondir(t *testing.T) {
	wd, _ := makeLinkedWorktree(t)
	// Repoint commondir at an unrelated absolute dir.
	elsewhere := t.TempDir()
	admin := readAdminDir(t, wd)
	if err := os.WriteFile(filepath.Join(admin, "commondir"), []byte(elsewhere+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]string{g.ReadPaths, g.AllowPaths} {
		for _, gp := range list {
			if strings.HasPrefix(gp, elsewhere) {
				t.Errorf("spoofed commondir leaked a grant under %s: %s", elsewhere, gp)
			}
		}
	}
	// Only the workdir itself should be allow-granted.
	for _, ap := range g.AllowPaths {
		if ap != wd {
			t.Errorf("unexpected allow grant for spoofed worktree: %s", ap)
		}
	}
}

// readAdminDir parses the admin-dir path out of a linked worktree's .git.
func readAdminDir(t *testing.T, workdir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(workdir, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(data)), "gitdir:"))
}

func TestResolveGrantsWorktreeAccessNone(t *testing.T) {
	wd, common := makeLinkedWorktree(t)
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessNone}}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]string{g.ReadPaths, g.AllowPaths} {
		for _, x := range list {
			if strings.HasPrefix(x, common) {
				t.Errorf("access=none must not grant common paths: %s", x)
			}
		}
	}
}

// TestResolveGrantsSubmoduleNoWorktreeGrants pins the submodule exclusion
// claim in the PR body: a submodule's admin dir lives under the parent's
// .git/modules/ but has NO commondir file, so ResolveWorktreeCommonDir
// returns ok=false and no extra grants are added.
func TestResolveGrantsSubmoduleNoWorktreeGrants(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	base := t.TempDir()
	mainRepo := filepath.Join(base, "main")
	testGitRun(t, base, "init", "-q", mainRepo)
	writeFile(t, filepath.Join(mainRepo, "a.txt"))
	testGitRun(t, mainRepo, "add", "a.txt")
	testGitRun(t, mainRepo, "commit", "-qm", "init")
	// Add mainRepo as a submodule of itself (creates a nested repo).
	subPath := filepath.Join(mainRepo, "sub")
	testGitRun(t, mainRepo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", mainRepo, "sub")
	testGitRun(t, mainRepo, "commit", "-qm", "add submodule")

	// The submodule workdir's .git is a gitdir: file.
	dotgit := filepath.Join(subPath, ".git")
	if fi, err := os.Lstat(dotgit); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("submodule .git must be a file, got Lstat=%v", fi)
	}
	// Confirm the submodule admin dir has NO commondir (the exclusion trigger).
	admin := readAdminDir(t, subPath)
	if _, err := os.Stat(filepath.Join(admin, "commondir")); err == nil {
		t.Fatalf("submodule admin dir has a commondir file — exclusion premise changed")
	}

	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	g, err := ResolveGrants(p, subPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	// No grant may reach the parent repo's common dir via the submodule.
	// (subPath = mainRepo/sub lives under mainRepo, not under
	// mainRepo/.git, so the common-prefix check alone is sufficient.)
	common := filepath.Join(mainRepo, ".git")
	if resolved, rerr := filepath.EvalSymlinks(common); rerr == nil {
		common = resolved
	}
	for _, list := range [][]string{g.ReadPaths, g.WritePaths, g.AllowPaths} {
		for _, gp := range list {
			if gp == common || strings.HasPrefix(gp, common+string(filepath.Separator)) {
				t.Errorf("submodule leaked a grant into the parent common dir: %s", gp)
			}
		}
	}
	// Only the submodule workdir itself should be allow-granted (plus baseline).
	for _, ap := range g.AllowPaths {
		if ap == subPath {
			continue
		}
		if strings.HasPrefix(ap, common+string(filepath.Separator)) {
			t.Errorf("submodule must not allow-grant paths under the parent common dir: %s", ap)
		}
	}
}

// TestResolveGrantsWorktreeAccessWrite pins the AccessWrite (write-only)
// worktree path: git must read objects/refs to commit, so the worktree
// subdirs are granted read+write even though the workdir access is
// write-only. config/info/packed-refs/hooks stay read-only.
func TestResolveGrantsWorktreeAccessWrite(t *testing.T) {
	wd, common := makeLinkedWorktree(t)
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessWrite}}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Write subdirs must be in AllowPaths (read+write), not just WritePaths,
	// because git must read objects/refs it commits.
	for _, sub := range []string{"objects", "refs", "logs", filepath.Join("worktrees", "wt")} {
		want := filepath.Join(common, sub)
		if !slices.Contains(g.AllowPaths, want) {
			t.Errorf("AccessWrite: allow missing %s: %v", want, g.AllowPaths)
		}
	}
	// Read-only subdirs must be in ReadPaths, never writable.
	for _, sub := range []string{"config", "info", "packed-refs", "hooks"} {
		want := filepath.Join(common, sub)
		if !slices.Contains(g.ReadPaths, want) {
			t.Errorf("AccessWrite: read missing %s: %v", want, g.ReadPaths)
		}
		if slices.Contains(g.AllowPaths, want) || slices.Contains(g.WritePaths, want) {
			t.Errorf("AccessWrite: %s must not be writable", want)
		}
	}
}

// TestResolveGrantsBareRepoWorktree pins that a worktree created from a
// bare repository (common dir is the bare repo dir itself) resolves
// correctly through the git-invariant check.
func TestResolveGrantsBareRepoWorktree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	base := t.TempDir()
	bareRepo := filepath.Join(base, "repo.git")
	testGitRun(t, base, "init", "-q", "--bare", bareRepo)
	// Seed the bare repo with an initial commit via a temp clone.
	clone := filepath.Join(base, "clone")
	testGitRun(t, base, "clone", "-q", bareRepo, clone)
	writeFile(t, filepath.Join(clone, "seed"))
	testGitRun(t, clone, "add", "seed")
	testGitRun(t, clone, "commit", "-qm", "init")
	testGitRun(t, clone, "push", "-q", "origin", "HEAD:main")
	// Point the bare repo's HEAD at the pushed branch so worktree add works.
	testGitRun(t, bareRepo, "symbolic-ref", "HEAD", "refs/heads/main")

	// Add a worktree from the bare repo.
	wt := filepath.Join(base, "wt")
	testGitRun(t, bareRepo, "worktree", "add", "-q", wt, "-b", "feature")

	common := bareRepo
	if resolved, rerr := filepath.EvalSymlinks(common); rerr == nil {
		common = resolved
	}
	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	g, err := ResolveGrants(p, wt, nil)
	if err != nil {
		t.Fatal(err)
	}
	admin := filepath.Join(common, "worktrees", "wt")
	wantAllow := []string{
		filepath.Join(common, "objects"),
		filepath.Join(common, "refs"),
		admin,
	}
	// logs/ exists only when core.logAllRefUpdates is set (default off
	// for bare repos); ExpandExisting drops it if absent, which is correct.
	if _, lerr := os.Stat(filepath.Join(common, "logs")); lerr == nil {
		wantAllow = append(wantAllow, filepath.Join(common, "logs"))
	}
	for _, want := range wantAllow {
		if !slices.Contains(g.AllowPaths, want) {
			t.Errorf("bare repo: allow missing %s: %v", want, g.AllowPaths)
		}
	}
	if !slices.Contains(g.ReadPaths, filepath.Join(common, "config")) {
		t.Errorf("bare repo: read missing config: %v", g.ReadPaths)
	}
	if !slices.Contains(g.ReadPaths, filepath.Join(common, "hooks")) {
		t.Errorf("bare repo: hooks must be readable: %v", g.ReadPaths)
	}
}

// TestResolveGrantsConcurrentWorktreesIsolation verifies that two
// worktrees sharing one common dir each get grants for their OWN admin
// dir only — never the sibling worktree's admin dir. Without this, a
// second worktree's index/HEAD could be corrupted by the first.
func TestResolveGrantsConcurrentWorktreesIsolation(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	base := t.TempDir()
	mainRepo := filepath.Join(base, "main")
	testGitRun(t, base, "init", "-q", mainRepo)
	writeFile(t, filepath.Join(mainRepo, "a.txt"))
	testGitRun(t, mainRepo, "add", "a.txt")
	testGitRun(t, mainRepo, "commit", "-qm", "init")

	wt1 := filepath.Join(base, "wt1")
	wt2 := filepath.Join(base, "wt2")
	testGitRun(t, mainRepo, "worktree", "add", "-q", wt1, "-b", "feature1")
	testGitRun(t, mainRepo, "worktree", "add", "-q", wt2, "-b", "feature2")

	common := filepath.Join(mainRepo, ".git")
	if resolved, rerr := filepath.EvalSymlinks(common); rerr == nil {
		common = resolved
	}
	admin1 := filepath.Join(common, "worktrees", "wt1")
	admin2 := filepath.Join(common, "worktrees", "wt2")

	p := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}

	g1, err := ResolveGrants(p, wt1, nil)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := ResolveGrants(p, wt2, nil)
	if err != nil {
		t.Fatal(err)
	}
	// wt1 must grant admin1, NOT admin2.
	if !slices.Contains(g1.AllowPaths, admin1) {
		t.Errorf("wt1 missing own admin dir %s: %v", admin1, g1.AllowPaths)
	}
	if slices.Contains(g1.AllowPaths, admin2) {
		t.Errorf("wt1 must not grant sibling admin dir %s", admin2)
	}
	// wt2 must grant admin2, NOT admin1.
	if !slices.Contains(g2.AllowPaths, admin2) {
		t.Errorf("wt2 missing own admin dir %s: %v", admin2, g2.AllowPaths)
	}
	if slices.Contains(g2.AllowPaths, admin1) {
		t.Errorf("wt2 must not grant sibling admin dir %s", admin1)
	}
	// Both share objects/refs/logs (the common subdirs) — that's correct
	// and expected. The isolation is about per-worktree admin dirs only.
}

// writeFile is a tiny helper for the deny tests.
func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDenyFullCLIPipeline exercises the exact path `omac sandbox run`
// takes — ParseFlags -> Merge -> ResolveGrants -> backend generation —
// to prove a `--deny .env` on the command line reaches the actual mask.
// (A live sandbox-exec/bwrap launch cannot run in this dev environment,
// so this is the end-to-end check below the process boundary.)
func TestDenyFullCLIPipeline(t *testing.T) {
	wd := t.TempDir()
	env := filepath.Join(wd, ".env")
	writeFile(t, env)
	keep := filepath.Join(wd, "app.py")
	writeFile(t, keep)

	// Args exactly as a user would type after `omac sandbox run`.
	flags, err := sandboxprofile.ParseFlags([]string{
		"--deny", ".env", "--block-net", "--", "cat", ".env",
	})
	if err != nil {
		t.Fatalf("ParseFlags: %v", err)
	}

	// Start from a profile that grants the cwd read+write (the default
	// posture) and merge the flags, as run.go does.
	base := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
	}
	merged, _ := sandboxprofile.Merge(base, flags)
	if err := merged.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	g, err := ResolveGrants(merged, wd, nil)
	if err != nil {
		t.Fatalf("ResolveGrants: %v", err)
	}

	// .env masked, app.py not.
	if !slices.Contains(g.ProtectedPaths, env) {
		t.Errorf("--deny .env did not protect %s: %v", env, g.ProtectedPaths)
	}
	if slices.Contains(g.ProtectedPaths, keep) {
		t.Error("app.py must remain accessible")
	}

	// Linux backend masks the file with --ro-bind /dev/null.
	argv, err := BuildBwrapArgv(g, []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argv, " "), "--ro-bind /dev/null "+env) {
		t.Errorf("bwrap argv missing deny mask for %s", env)
	}
	// macOS backend denies read+write on the file.
	sbpl := GenerateSBPL(g)
	if !strings.Contains(sbpl, "(deny file-read* (subpath \""+env+"\"))") ||
		!strings.Contains(sbpl, "(deny file-write* (subpath \""+env+"\"))") {
		t.Errorf("SBPL missing deny rules for %s:\n%s", env, sbpl)
	}
}

func TestResolveGrantsDenyBasenameGlobInWorkdir(t *testing.T) {
	wd := t.TempDir()
	env := filepath.Join(wd, ".env")
	writeFile(t, env)
	nested := filepath.Join(wd, "sub")
	if err := os.Mkdir(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	nestedEnv := filepath.Join(nested, ".env")
	writeFile(t, nestedEnv)
	keep := filepath.Join(wd, "main.go")
	writeFile(t, keep)

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Deny: []string{".env"}},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, env) {
		t.Errorf("cwd .env not protected: %v", g.ProtectedPaths)
	}
	if !slices.Contains(g.ProtectedPaths, nestedEnv) {
		t.Errorf("nested .env not protected: %v", g.ProtectedPaths)
	}
	if slices.Contains(g.ProtectedPaths, keep) {
		t.Error("non-matching file must not be protected")
	}
}

func TestResolveGrantsDenyExplicitPath(t *testing.T) {
	wd := t.TempDir()
	secret := filepath.Join(wd, "config", "prod.env")
	if err := os.MkdirAll(filepath.Dir(secret), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, secret)

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Deny: []string{secret}}, // absolute path form
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, secret) {
		t.Errorf("explicit deny path not protected: %v", g.ProtectedPaths)
	}
}

func TestResolveGrantsDenyDirGlobMatchesDirectory(t *testing.T) {
	wd := t.TempDir()
	secretsDir := filepath.Join(wd, ".secrets")
	if err := os.Mkdir(secretsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(secretsDir, "token")
	writeFile(t, inside)

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Deny: []string{".secrets"}},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, secretsDir) {
		t.Errorf("matched directory not protected: %v", g.ProtectedPaths)
	}
	// The walk must not descend into the matched dir (the dir mask
	// covers everything inside it), so the inner file is not listed.
	if slices.Contains(g.ProtectedPaths, inside) {
		t.Error("walk should not descend into a matched directory")
	}
}

func TestDenyProducesMaskInBackends(t *testing.T) {
	wd := t.TempDir()
	env := filepath.Join(wd, ".env")
	writeFile(t, env)

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Deny: []string{".env"}},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Linux: a denied file inside a granted tree is masked with
	// --ro-bind /dev/null <path>.
	argv, err := BuildBwrapArgv(g, []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argv, " "), "--ro-bind /dev/null "+env) {
		t.Errorf("bwrap argv missing deny mask for %s", env)
	}

	// macOS: a deny rule for the path appears in the SBPL.
	sbpl := GenerateSBPL(g)
	if !strings.Contains(sbpl, "(deny file-read* (subpath \""+env+"\"))") {
		t.Errorf("SBPL missing deny rule for %s:\n%s", env, sbpl)
	}
}

func TestResolveGrantsDenyGlobDoesNotScanBaseline(t *testing.T) {
	// A deny glob like "*.so" must not trigger a walk of baseline
	// system trees (e.g. /usr); only granted non-baseline roots. We
	// assert by timing/behaviour proxy: an empty workdir grant with a
	// broad glob yields no matches and returns promptly.
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Deny: []string{"*.so"}},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, prot := range g.ProtectedPaths {
		if strings.HasPrefix(prot, "/usr/") || strings.HasPrefix(prot, "/lib") {
			t.Errorf("baseline tree was scanned for glob: %s", prot)
		}
	}
}

// TestResolveGrantsWorkdirEnvProtectedByDefault verifies that a
// workdir-local .env / .envrc is masked by the baseline
// WorkdirProtected set without any --deny flag, and that
// filesystem.override_deny can punch a hole through it.
func TestResolveGrantsWorkdirEnvProtectedByDefault(t *testing.T) {
	wd := t.TempDir()
	env := filepath.Join(wd, ".env")
	writeFile(t, env)
	envrc := filepath.Join(wd, ".envrc")
	writeFile(t, envrc)
	envLocal := filepath.Join(wd, ".env.local")
	writeFile(t, envLocal)
	envProduction := filepath.Join(wd, ".env.production")
	writeFile(t, envProduction)
	envProductionLocal := filepath.Join(wd, ".env.production.local")
	writeFile(t, envProductionLocal)
	nested := filepath.Join(wd, "config")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	nestedEnv := filepath.Join(nested, ".env")
	writeFile(t, nestedEnv)
	keep := filepath.Join(wd, "main.go")
	writeFile(t, keep)

	t.Run("default protects .env and .envrc", func(t *testing.T) {
		p := &sandboxprofile.Profile{
			Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		}
		g, err := ResolveGrants(p, wd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(g.ProtectedPaths, env) {
			t.Errorf("workdir .env not protected by default: %v", g.ProtectedPaths)
		}
		if !slices.Contains(g.ProtectedPaths, envrc) {
			t.Errorf("workdir .envrc not protected by default: %v", g.ProtectedPaths)
		}
		if !slices.Contains(g.ProtectedPaths, nestedEnv) {
			t.Errorf("nested .env not protected by default: %v", g.ProtectedPaths)
		}
		if !slices.Contains(g.ProtectedPaths, envLocal) {
			t.Errorf("workdir .env.local not protected by default: %v", g.ProtectedPaths)
		}
		if !slices.Contains(g.ProtectedPaths, envProduction) {
			t.Errorf("workdir .env.production not protected by default: %v", g.ProtectedPaths)
		}
		if !slices.Contains(g.ProtectedPaths, envProductionLocal) {
			t.Errorf("workdir .env.production.local not protected by default: %v", g.ProtectedPaths)
		}
		if slices.Contains(g.ProtectedPaths, keep) {
			t.Error("non-.env file must not be protected")
		}
	})

	t.Run("override_deny basename punches hole", func(t *testing.T) {
		p := &sandboxprofile.Profile{
			Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
			Filesystem: sandboxprofile.Filesystem{OverrideDeny: []string{".env"}},
		}
		g, err := ResolveGrants(p, wd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(g.ProtectedPaths, env) {
			t.Errorf(".env should be unprotected via override_deny: %v", g.ProtectedPaths)
		}
		if slices.Contains(g.ProtectedPaths, nestedEnv) {
			t.Errorf("nested .env should be unprotected via override_deny: %v", g.ProtectedPaths)
		}
		// .envrc is not overridden and stays protected.
		if !slices.Contains(g.ProtectedPaths, envrc) {
			t.Errorf(".envrc should remain protected: %v", g.ProtectedPaths)
		}
	})

	t.Run("override_deny absolute path punches hole", func(t *testing.T) {
		p := &sandboxprofile.Profile{
			Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
			Filesystem: sandboxprofile.Filesystem{OverrideDeny: []string{env}},
		}
		g, err := ResolveGrants(p, wd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(g.ProtectedPaths, env) {
			t.Errorf("absolute override_deny should unprotect %s: %v", env, g.ProtectedPaths)
		}
		// Nested .env is a different absolute path and stays protected.
		if !slices.Contains(g.ProtectedPaths, nestedEnv) {
			t.Errorf("nested .env should remain protected: %v", g.ProtectedPaths)
		}
	})
}

// TestResolveGrantsBaselineWorkdirDenyDoesNotScanBaseline mirrors
// TestResolveGrantsDenyGlobDoesNotScanBaseline but for the baseline
// WorkdirProtected walk (resolveBaselineWorkdirDeny). The invariant
// holds today (shares denyScan), but a regression that accidentally
// passed base.Read into the baseline resolver would go undetected
// without this guard.
func TestResolveGrantsBaselineWorkdirDenyDoesNotScanBaseline(t *testing.T) {
	wd := t.TempDir()
	env := filepath.Join(wd, ".env")
	writeFile(t, env)

	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Baseline .env protection is active.
	if !slices.Contains(g.ProtectedPaths, env) {
		t.Errorf("workdir .env not protected by default: %v", g.ProtectedPaths)
	}
	// No baseline system tree was scanned.
	for _, prot := range g.ProtectedPaths {
		if strings.HasPrefix(prot, "/usr/") || strings.HasPrefix(prot, "/lib") {
			t.Errorf("baseline tree was scanned for workdir deny: %s", prot)
		}
	}
}

// TestResolveGrantsUserDenyAndBaselineBothActive verifies that when
// both user deny globs and baseline workdir-protected basenames are
// active simultaneously, all matches are found and no duplicates appear.
func TestResolveGrantsUserDenyAndBaselineBothActive(t *testing.T) {
	wd := t.TempDir()
	env := filepath.Join(wd, ".env")
	writeFile(t, env)
	keyFile := filepath.Join(wd, "secret.key")
	writeFile(t, keyFile)
	keep := filepath.Join(wd, "app.go")
	writeFile(t, keep)

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Deny: []string{"*.key"}},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, env) {
		t.Errorf(".env (baseline) not protected: %v", g.ProtectedPaths)
	}
	if !slices.Contains(g.ProtectedPaths, keyFile) {
		t.Errorf("secret.key (user deny) not protected: %v", g.ProtectedPaths)
	}
	if slices.Contains(g.ProtectedPaths, keep) {
		t.Error("app.go must not be protected")
	}
	seen := map[string]bool{}
	for _, prot := range g.ProtectedPaths {
		if seen[prot] {
			t.Errorf("duplicate protected path: %s", prot)
		}
		seen[prot] = true
	}
}

// TestResolveGrantsBaselineEnvProtectedInExplicitGrant covers the
// documented promise for granted project dirs: a .env inside an
// explicitly read-granted tree is masked by the baseline set, not only
// inside the workdir.
func TestResolveGrantsBaselineEnvProtectedInExplicitGrant(t *testing.T) {
	granted := t.TempDir()
	env := filepath.Join(granted, ".env")
	writeFile(t, env)
	nested := filepath.Join(granted, "sub", ".env")
	if err := os.MkdirAll(filepath.Dir(nested), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, nested)
	wd := t.TempDir()

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Read: []string{granted}},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{env, nested} {
		if !slices.Contains(g.ProtectedPaths, want) {
			t.Errorf("baseline .env in explicit grant not protected: %s (%v)", want, g.ProtectedPaths)
		}
	}
}

// TestResolveGrantsDenyScanSkipsDependencyDirs covers layer 2: the walk
// does not descend into known dependency/cache trees, so a node_modules
// full of files cannot exhaust the entry cap. Every built-in name is
// exercised, so a name added to denyScanSkipDirNames is covered here by
// construction. The deliberate trade-off is that a .env inside a skipped
// tree stays unmasked.
func TestResolveGrantsDenyScanSkipsDependencyDirs(t *testing.T) {
	wd := t.TempDir()
	rootEnv := filepath.Join(wd, ".env")
	writeFile(t, rootEnv)
	kept := filepath.Join(wd, "sub", ".env")
	if err := os.MkdirAll(filepath.Dir(kept), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, kept)
	skipped := make([]string, 0, len(denyScanSkipDirNames))
	for name := range denyScanSkipDirNames {
		depEnv := filepath.Join(wd, name, "pkg", ".env")
		if err := os.MkdirAll(filepath.Dir(depEnv), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, depEnv)
		skipped = append(skipped, depEnv)
	}

	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{rootEnv, kept} {
		if !slices.Contains(g.ProtectedPaths, want) {
			t.Errorf(".env outside a skipped tree not protected: %s (%v)", want, g.ProtectedPaths)
		}
	}
	for _, depEnv := range skipped {
		if slices.Contains(g.ProtectedPaths, depEnv) {
			t.Errorf("dependency-tree .env must be pruned, not descended: %s", depEnv)
		}
	}
	// The loop above builds its fixtures from the map, so a removed
	// entry takes its coverage with it. Pin the load-bearing names so a
	// removal fails the suite instead of silently re-opening whole-tree
	// walks at every launch: the default profile's own grants (~/.nvm,
	// ~/.rustup), the tool-cache and doc-cited caches (~/.cache,
	// ~/.cargo), the any-platform claim (Library), and the #540 cache
	// (.conan2).
	for _, name := range []string{"node_modules", ".git", ".conan2", ".m2", ".pnpm-store", ".nvm", ".rustup", ".cargo", ".cache", "Library"} {
		if !denyScanSkipDirNames[name] {
			t.Errorf("built-in skip name %q was removed from denyScanSkipDirNames", name)
		}
	}
}

// TestResolveGrantsDenyScanSkipsDirectlyGrantedCacheRoot covers the #540
// shape: the granted root itself is a skip-named cache tree. The walk
// checks skipNames only for entries of a folder it already reads, so
// denyScanRoots drops such a root; walked whole, granting ~/.conan2
// would hit the entry limit again. The .env directly inside the cache
// stays readable, like in the nested case above, and the dropped root
// is announced: a grant that silently loses its .env masking would be
// indistinguishable from a scan that covers it.
func TestResolveGrantsDenyScanSkipsDirectlyGrantedCacheRoot(t *testing.T) {
	setDenyByName(t, false)
	wd := t.TempDir()
	cache := filepath.Join(t.TempDir(), ".conan2")
	writeFiles(t, filepath.Join(cache, "p"), 40)
	env := writeEnv(t, cache)

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{cache},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	g, err := ResolveGrants(p, wd, &notices)
	if err != nil {
		t.Fatalf("directly granted skip-named cache must not hit the entry limit: %v", err)
	}
	if len(g.NameDenyRoots) > 0 {
		t.Errorf("directly granted skip-named cache must not need the by-name fallback: %v", g.NameDenyRoots)
	}
	if slices.Contains(g.ProtectedPaths, env) {
		t.Errorf(".env directly inside a granted skip-named cache stays readable: %s", env)
	}
	want := "omac sandbox: notice: not scanning " + cache + ": .conan2 is on the .env scan's skip list, so this scan does not hide .env files in it; to hide one, add its path to filesystem.deny in your sandbox profile\n"
	if !strings.Contains(notices.String(), want) {
		t.Errorf("dropped grant must be announced: %q", notices.String())
	}
}

// The same skip-named cache granted in two lists yields one notice:
// denyScanRoots deduplicates the grants before the drop filter, so the
// drop is announced once.
func TestResolveGrantsDenyScanAnnouncesDualGrantOnce(t *testing.T) {
	setDenyByName(t, false)
	wd := t.TempDir()
	cache := filepath.Join(t.TempDir(), ".conan2")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{cache},
			Allow:    []string{cache},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	if _, err := ResolveGrants(p, wd, &notices); err != nil {
		t.Fatalf("a cache granted in two lists must not hit the entry limit: %v", err)
	}
	if got := strings.Count(notices.String(), "not scanning "); got != 1 {
		t.Errorf("a twice-granted cache must be announced once, got %d notices: %q", got, notices.String())
	}
}

// The same skip-named cache granted under two spellings, a symlink
// alias and the real path, is announced once per spelling: each grant
// is its own notice naming the path the profile wrote, and collapsing
// them by resolved folder would hide a spelling the user granted.
func TestResolveGrantsDenyScanAnnouncesEachGrantSpelling(t *testing.T) {
	setDenyByName(t, false)
	wd := t.TempDir()
	cache := filepath.Join(t.TempDir(), ".conan2")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "conan")
	if err := os.Symlink(cache, link); err != nil {
		t.Fatal(err)
	}

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{link},
			Allow:    []string{cache},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	if _, err := ResolveGrants(p, wd, &notices); err != nil {
		t.Fatalf("a cache granted under two spellings must not hit the entry limit: %v", err)
	}
	if got := strings.Count(notices.String(), "not scanning "); got != 2 {
		t.Errorf("two granted spellings are announced once each, got %d notices: %q", got, notices.String())
	}
	for _, spelling := range []string{link, cache} {
		if !strings.Contains(notices.String(), "not scanning "+spelling+":") {
			t.Errorf("each granted spelling is named in its own notice: %q", notices.String())
		}
	}
}

// A not-scanning notice for a grant the default profile also grants
// (~/.nvm) is baseline noise and stays on the notices writer. A grant
// the user added is additionally written to the screen writer, so the
// protection loss is visible before the harness takes over the
// terminal.
func TestResolveGrantsAnnouncesUserGrantOnScreen(t *testing.T) {
	setDenyByName(t, false)
	home := t.TempDir()
	t.Setenv("HOME", home)
	nvm := filepath.Join(home, ".nvm")
	if err := os.MkdirAll(nvm, 0o755); err != nil {
		t.Fatal(err)
	}
	userCache := filepath.Join(t.TempDir(), ".conan2")
	if err := os.MkdirAll(userCache, 0o755); err != nil {
		t.Fatal(err)
	}

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{nvm, userCache},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices, screen strings.Builder
	if _, err := ResolveGrantsWithScreen(p, t.TempDir(), &notices, &screen); err != nil {
		t.Fatalf("skip-named grants must not hit the entry limit: %v", err)
	}
	if got := strings.Count(notices.String(), "not scanning "); got != 2 {
		t.Fatalf("both dropped grants are announced on the notices writer, got %d: %q", got, notices.String())
	}
	if strings.Contains(screen.String(), nvm) {
		t.Errorf("a default-profile grant is expected on every machine and stays log-only: %q", screen.String())
	}
	if !strings.Contains(screen.String(), "not scanning "+userCache+":") {
		t.Errorf("a user-added grant losing .env masking must reach the screen: %q", screen.String())
	}
}

// A workdir whose own name is on the skip list stays a scan root: the
// skip-name filter runs before the workdir joins, so a checkout named
// `build` keeps its top-level .env protected.
func TestResolveGrantsDenyScanScansSkipNamedWorkdir(t *testing.T) {
	setDenyByName(t, false)
	wd := filepath.Join(t.TempDir(), "build")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	env := writeEnv(t, wd)

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)}},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, env) {
		t.Errorf("skip-named workdir must stay a scan root: %v", g.ProtectedPaths)
	}
}

// A skip-named workdir that is also granted explicitly is dropped by
// the skip-name filter without a notice: the workdir join puts the
// folder back on the scan, so announcing the drop would claim its
// .env files stay readable while they are masked.
func TestResolveGrantsDenyScanWorkdirGrantNotAnnounced(t *testing.T) {
	setDenyByName(t, false)
	wd := filepath.Join(t.TempDir(), "build")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	env := writeEnv(t, wd)

	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{wd},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	g, err := ResolveGrants(p, wd, &notices)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, env) {
		t.Errorf("workdir granted explicitly must stay a scan root: %v", g.ProtectedPaths)
	}
	if strings.Contains(notices.String(), "not scanning ") {
		t.Errorf("a grant that is the workdir stays scanned and must not be announced as dropped: %q", notices.String())
	}
}

// A skip-named workdir granted under another spelling that names the
// same folder (a symlink to it, or from it) is not announced either:
// the guard resolves both sides through pathForms, so the folder is
// recognized as the workdir however it is spelled. Deleting the guard
// in favor of literal equality fails both cases.
func TestResolveGrantsDenyScanWorkdirGrantSymlinkedNotAnnounced(t *testing.T) {
	setDenyByName(t, false)
	real := filepath.Join(t.TempDir(), "build")
	writeFiles(t, filepath.Join(real, "pkg"), 5)
	writeEnv(t, real)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ workdir, grant string }{
		{workdir: link, grant: real},
		{workdir: real, grant: link},
	} {
		p := &sandboxprofile.Profile{
			Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
			Filesystem: sandboxprofile.Filesystem{
				Read:     []string{tc.grant},
				DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
			},
		}
		var notices strings.Builder
		g, err := ResolveGrants(p, tc.workdir, &notices)
		if err != nil {
			t.Fatalf("workdir %s, grant %s: %v", tc.workdir, tc.grant, err)
		}
		if strings.Contains(notices.String(), "not scanning ") {
			t.Errorf("workdir %s, grant %s: a grant that is the workdir must not be announced: %q", tc.workdir, tc.grant, notices.String())
		}
		if !slices.Contains(g.ProtectedPaths, filepath.Join(tc.workdir, ".env")) {
			t.Errorf("workdir %s, grant %s: the workdir join must keep the folder scanned: %v", tc.workdir, tc.grant, g.ProtectedPaths)
		}
	}
}

// A grant that differs from the process workdir only in letter case
// names the same folder on macOS's case-insensitive filesystem, so the
// guard recognizes it by file identity, not by spelling. Where the
// re-cased spelling does not stat (case-sensitive filesystems), the
// premise does not hold and the test skips.
func TestResolveGrantsDenyScanWorkdirGrantCaseVariantNotAnnounced(t *testing.T) {
	setDenyByName(t, false)
	real := filepath.Join(t.TempDir(), "build")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	writeEnv(t, real)
	wd := filepath.Join(filepath.Dir(real), "Build")
	if _, err := os.Stat(wd); err != nil {
		t.Skipf("the re-cased spelling does not stat on this filesystem: %v", err)
	}

	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{real},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	g, err := ResolveGrants(p, wd, &notices)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, filepath.Join(wd, ".env")) {
		t.Errorf("the workdir join must keep the case-variant folder scanned: %v", g.ProtectedPaths)
	}
	if strings.Contains(notices.String(), "not scanning ") {
		t.Errorf("a grant that names the workdir must not be announced, whatever the case: %q", notices.String())
	}
}

// A workdir inside a dropped skip-named grant stays scanned (the workdir
// join), so the notice must say so: the flat claim would tell someone
// their checkout's .env files are readable while the scan masks them.
func TestResolveGrantsDenyScanAnnouncesNestedWorkdirStillScanned(t *testing.T) {
	setDenyByName(t, false)
	root := filepath.Join(t.TempDir(), "build")
	proj := filepath.Join(root, "proj")
	env := writeEnv(t, proj)

	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{root},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	g, err := ResolveGrants(p, proj, &notices)
	if err != nil {
		t.Fatalf("a grant containing the workdir must not hit the entry limit: %v", err)
	}
	if !slices.Contains(g.ProtectedPaths, env) {
		t.Errorf("the workdir inside a dropped root stays scanned: %v", g.ProtectedPaths)
	}
	want := "omac sandbox: notice: not scanning " + root + ": build is on the .env scan's skip list, so this scan does not hide .env files in it (folders inside it that are granted separately, your working directory included, are still scanned); to hide one, add its path to filesystem.deny in your sandbox profile\n"
	if !strings.Contains(notices.String(), want) {
		t.Errorf("the notice must stay true while the workdir inside is scanned: %q", notices.String())
	}
}

// A second grant inside a dropped skip-named root is a scan root of its
// own, so the notice for the dropped root must carry the nested
// qualifier without naming the working directory: the workdir is a
// different folder here, and claiming it is scanned inside this root
// would be false.
func TestResolveGrantsDenyScanAnnouncesNestedGrantStillScanned(t *testing.T) {
	setDenyByName(t, false)
	root := filepath.Join(t.TempDir(), "build")
	sub := filepath.Join(root, "sub")
	env := writeEnv(t, sub)

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{root, sub},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	g, err := ResolveGrants(p, t.TempDir(), &notices)
	if err != nil {
		t.Fatalf("a skip-named grant with a nested grant must not hit the entry limit: %v", err)
	}
	if !slices.Contains(g.ProtectedPaths, env) {
		t.Errorf("a grant inside a dropped root stays scanned: %v", g.ProtectedPaths)
	}
	want := "omac sandbox: notice: not scanning " + root + ": build is on the .env scan's skip list, so this scan does not hide .env files in it (folders inside it that are granted separately are still scanned); to hide one, add its path to filesystem.deny in your sandbox profile\n"
	if !strings.Contains(notices.String(), want) {
		t.Errorf("the notice must stay true while a grant inside is scanned: %q", notices.String())
	}
}

// A deny_scan.skip_dir_names entry drops a directly granted root of
// that name, so the advice the entry-limit refusal gives also works
// for the granted folder itself, which is announced with the entry's
// name like a built-in skip name.
func TestResolveGrantsDenyScanSkipsProfileNamedGrantedRoot(t *testing.T) {
	setDenyByName(t, false)
	cache := filepath.Join(t.TempDir(), "build-gradle")
	writeFiles(t, filepath.Join(cache, "pkg"), 40)
	env := writeEnv(t, cache)

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{cache},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20), SkipDirNames: []string{"build-gradle"}},
		},
	}
	var notices strings.Builder
	g, err := ResolveGrants(p, t.TempDir(), &notices)
	if err != nil {
		t.Fatalf("profile skip name must drop a directly granted over-limit root: %v", err)
	}
	if len(g.NameDenyRoots) > 0 {
		t.Errorf("profile skip name must not need the by-name fallback: %v", g.NameDenyRoots)
	}
	if slices.Contains(g.ProtectedPaths, env) {
		t.Errorf(".env inside a root dropped by a profile skip name stays readable: %s", env)
	}
	want := "omac sandbox: notice: not scanning " + cache + ": build-gradle is on the .env scan's skip list, so this scan does not hide .env files in it; to hide one, add its path to filesystem.deny in your sandbox profile\n"
	if !strings.Contains(notices.String(), want) {
		t.Errorf("a root dropped by a profile skip name must be announced: %q", notices.String())
	}
}

// A granted symlink that resolves into a skip-named tree is dropped by
// its resolved form, so the #540 refusal cannot return through a
// symlink such as ~/conan -> ~/.conan2. The notice names the matched
// basename, not the symlink's own name: only the folder the link
// points to is on the skip list.
func TestResolveGrantsDenyScanSkipsSymlinkedSkipNamedRoot(t *testing.T) {
	setDenyByName(t, false)
	real := filepath.Join(t.TempDir(), "build")
	writeFiles(t, filepath.Join(real, "pkg"), 40)
	env := writeEnv(t, real)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{link},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	g, err := ResolveGrants(p, t.TempDir(), &notices)
	if err != nil {
		t.Fatalf("a symlink into a skip-named tree must not hit the entry limit: %v", err)
	}
	if len(g.NameDenyRoots) > 0 {
		t.Errorf("a symlink into a skip-named tree must not need the by-name fallback: %v", g.NameDenyRoots)
	}
	for _, spelling := range []string{env, filepath.Join(link, "pkg", ".env")} {
		if slices.Contains(g.ProtectedPaths, spelling) {
			t.Errorf(".env inside a symlinked skip-named tree stays readable: %s", spelling)
		}
	}
	want := "omac sandbox: notice: not scanning " + link + ": build is on the .env scan's skip list, so this scan does not hide .env files in it; to hide one, add its path to filesystem.deny in your sandbox profile\n"
	if !strings.Contains(notices.String(), want) {
		t.Errorf("the notice must name the matched basename, not the symlink's own name: %q", notices.String())
	}
}

// A grant spelled with different case than the on-disk folder names the
// same folder on macOS's case-insensitive filesystem, so the drop must
// recognize it through the folder's on-disk name: the entry limit is
// not hit, and the notice names the real spelling. Where the re-cased
// spelling does not stat (case-sensitive filesystems), the premise
// does not hold and the test skips.
func TestResolveGrantsDenyScanSkipsCaseVariantGrantedRoot(t *testing.T) {
	setDenyByName(t, false)
	cache := filepath.Join(t.TempDir(), ".conan2")
	writeFiles(t, filepath.Join(cache, "p"), 40)
	env := writeEnv(t, cache)
	misCased := filepath.Join(filepath.Dir(cache), ".CONAN2")
	if _, err := os.Stat(misCased); err != nil {
		t.Skipf("the re-cased spelling does not stat on this filesystem: %v", err)
	}

	p := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     []string{misCased},
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(20)},
		},
	}
	var notices strings.Builder
	g, err := ResolveGrants(p, t.TempDir(), &notices)
	if err != nil {
		t.Fatalf("a grant in another letter case must be dropped, not walked into the entry limit: %v", err)
	}
	if slices.Contains(g.ProtectedPaths, env) {
		t.Errorf(".env inside a case-variant granted cache stays readable: %s", env)
	}
	want := "omac sandbox: notice: not scanning " + misCased + ": .conan2 is on the .env scan's skip list, so this scan does not hide .env files in it; to hide one, add its path to filesystem.deny in your sandbox profile\n"
	if !strings.Contains(notices.String(), want) {
		t.Errorf("the notice must name the on-disk spelling, not the grant's: %q", notices.String())
	}
}

// onDiskBase resolves a grant's spelled basename to the folder's
// on-disk name: the case variant wins only where the exact spelling
// does not sit next to it, and no variant means no match. The sibling
// pair needs a filesystem that holds two case-variant names, so the
// exact-spelling case skips where it cannot be built.
func TestOnDiskBase(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "build"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("case variant", func(t *testing.T) {
		name, ok := onDiskBase(filepath.Join(dir, "BUILD"))
		if !ok || name != "build" {
			t.Errorf("a spelled basename with only a case variant on disk must resolve to it: got %q, %v", name, ok)
		}
	})
	t.Run("no variant", func(t *testing.T) {
		if name, ok := onDiskBase(filepath.Join(dir, "dist")); ok {
			t.Errorf("a basename with no case variant on disk must not match: got %q", name)
		}
	})
	t.Run("exact spelling wins", func(t *testing.T) {
		exact := filepath.Join(dir, "BUILD")
		if err := os.Mkdir(exact, 0o755); err != nil {
			t.Skipf("the filesystem does not hold two case-variant names: %v", err)
		}
		if name, ok := onDiskBase(exact); ok {
			t.Errorf("the exact spelling must win over the variant sibling: got %q, %v", name, ok)
		}
	})
}

// TestResolveGrantsDenyScanPrunesProtectedDirs covers layer 1: the walk
// does not descend into a subtree an ancestor rule already denies. The
// ancestor itself stays protected; a .env inside it is not enumerated
// because the ancestor deny already masks it.
func TestResolveGrantsDenyScanPrunesProtectedDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshEnv := filepath.Join(home, ".ssh", ".env")
	if err := os.MkdirAll(filepath.Dir(sshEnv), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, sshEnv)
	homeEnv := filepath.Join(home, ".env")
	writeFile(t, homeEnv)
	wd := t.TempDir()

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Read: []string{home}},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, homeEnv) {
		t.Errorf("home .env not protected: %v", g.ProtectedPaths)
	}
	if !slices.Contains(g.ProtectedPaths, filepath.Join(home, ".ssh")) {
		t.Errorf("~/.ssh must stay protected: %v", g.ProtectedPaths)
	}
	if slices.Contains(g.ProtectedPaths, sshEnv) {
		t.Errorf("protected subtree must be pruned, not descended: %s", sshEnv)
	}
}

// A range in the profile reaches the kernel-rule layer as the same
// per-port list the user could have written out by hand.
func TestResolveGrantsExpandsPortRanges(t *testing.T) {
	p, err := sandboxprofile.Parse([]byte(`{"network": {
		"listen_port": ["8000-8100"],
		"allow_tcp_connect": ["9000-9010"]
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	g, err := ResolveGrants(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(g.ListenPorts), 101; got != want {
		t.Errorf("ListenPorts has %d ports, want %d", got, want)
	}
	if got, want := len(g.AllowTCPConnect), 11; got != want {
		t.Errorf("AllowTCPConnect has %d ports, want %d", got, want)
	}
	args := Stage2Args(g)
	if !stage2HasPort(args, "--bind-tcp", 8050) {
		t.Errorf("Stage2Args lacks --bind-tcp 8050: %v", args)
	}
	if !stage2HasPort(args, "--connect-tcp", 9000) {
		t.Errorf("Stage2Args lacks --connect-tcp 9000: %v", args)
	}
	if stage2HasPort(args, "--bind-tcp", 8999) {
		t.Errorf("Stage2Args grants bind on 8999, outside every range: %v", args)
	}
}

func stage2HasPort(args []string, flag string, port int) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == strconv.Itoa(port) {
			return true
		}
	}
	return false
}

func TestResolveGrantsKeepsSharedOpenCodePTYDirProtected(t *testing.T) {
	shared := sandboxprofile.SharedOpenCodePTYDir()
	for _, grant := range []string{shared, "/tmp", "/private/tmp"} {
		t.Run(grant, func(t *testing.T) {
			p := &sandboxprofile.Profile{Filesystem: sandboxprofile.Filesystem{AllowUnixDir: []string{grant}}}
			g, err := ResolveGrants(p, t.TempDir(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(g.ProtectedPaths, shared) {
				t.Errorf("a profile that grants %s loses the protection of %s: %v", grant, shared, g.ProtectedPaths)
			}
		})
	}

	p := &sandboxprofile.Profile{Filesystem: sandboxprofile.Filesystem{OverrideDeny: []string{shared}}}
	g, err := ResolveGrants(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(g.ProtectedPaths, shared) {
		t.Errorf("override_deny of %s leaves it protected", shared)
	}
}
