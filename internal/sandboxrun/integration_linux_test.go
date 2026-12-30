//go:build linux

package sandboxrun

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxdeny"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/testbuild"
)

// skipOrFailCI skips locally but fails in CI (GITHUB_ACTIONS=true), so a
// missing capability there reads as an infrastructure regression instead of
// a silently green run with zero coverage from the gated tests.
func skipOrFailCI(t *testing.T, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

// requireBwrap skips locally when bubblewrap is unavailable (CI containers
// often lack the userns privileges too); in CI it fails the test instead.
func requireBwrap(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bwrap"); err != nil {
		skipOrFailCI(t, "bwrap not installed: %v", err)
	}
	// Smoke-test: user namespaces may be disabled.
	if err := exec.Command("bwrap", "--ro-bind", "/", "/", "true").Run(); err != nil {
		skipOrFailCI(t, "bwrap not functional here: %v", err)
	}
}

// runBwrapped builds the argv via BuildBwrapArgv with a trivial inner
// command (no stage2 — Landlock needs the omac binary; fs tests don't).
func runBwrapped(t *testing.T, g *Grants, innerArgv ...string) (string, int) {
	t.Helper()
	argv, err := BuildBwrapArgv(g, innerArgv)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec: %v (%s)", err, out)
		}
	}
	return string(out), code
}

// runBwrappedShell runs a shell command inside the sandbox with stdin
// held open (as a harness holds its Bash tool's) and a deadline, so a
// hang inside the namespace fails the test instead of the package.
// finished=false means the deadline killed it.
func runBwrappedShell(t *testing.T, g *Grants, timeout time.Duration, script string) (out string, code int, finished bool) {
	t.Helper()
	argv, err := BuildBwrapArgv(g, []string{"/bin/sh", "-c", script})
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = r
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	// A process blocking on stdin outlives the kill and holds the output
	// pipe open; WaitDelay stops Wait from blocking on it.
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil && ctx.Err() == nil {
		t.Fatalf("exec: %v (%s)", err, buf.String())
	}
	return buf.String(), code, ctx.Err() == nil
}

func linuxTestGrants(t *testing.T) *Grants {
	t.Helper()
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, wd, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestIntegrationUnboundPathAbsent(t *testing.T) {
	requireBwrap(t)
	g := linuxTestGrants(t)
	out, code := runBwrapped(t, g, "/bin/ls", "/root")
	if code == 0 {
		t.Errorf("/root should be absent, ls got: %s", out)
	}
	// And a probe with test -e must say it doesn't exist (ENOENT, not EACCES).
	out, _ = runBwrapped(t, g, "/bin/sh", "-c", "test -e /root && echo EXISTS || echo ABSENT")
	if !strings.Contains(out, "ABSENT") {
		t.Errorf("unbound path should be ENOENT: %s", out)
	}
}

func TestIntegrationRoBindWriteDenied(t *testing.T) {
	requireBwrap(t)
	roDir := t.TempDir()
	roFile := filepath.Join(roDir, "cfg.txt")
	if err := os.WriteFile(roFile, []byte("cfg"), 0o644); err != nil {
		t.Fatal(err)
	}
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Read: []string{roDir}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, code := runBwrapped(t, g, "/bin/cat", roFile); code != 0 {
		t.Error("read of ro-bound file failed")
	}
	if _, code := runBwrapped(t, g, "/bin/sh", "-c", "echo x >> "+roFile); code == 0 {
		t.Error("write to ro-bind should fail")
	}
}

func TestIntegrationWorkdirWritable(t *testing.T) {
	requireBwrap(t)
	g := linuxTestGrants(t)
	f := filepath.Join(g.Workdir, "out.txt")
	if _, code := runBwrapped(t, g, "/bin/sh", "-c", fmt.Sprintf("echo hi > %s && cat %s", f, f)); code != 0 {
		t.Error("workdir rw failed")
	}
}

func TestIntegrationProtectedMaskedUnderGrant(t *testing.T) {
	requireBwrap(t)
	// Stage a synthetic home: the broad grant must be a small scan root, and
	// a real CI home can overflow the protected-basename scan, which now
	// fails closed. A sentinel file makes the tmpfs mask observable.
	home := stagedHome(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Read: []string{home}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := runBwrapped(t, g, "/bin/sh", "-c", "ls -A "+sshDir+" | wc -l")
	if strings.TrimSpace(out) != "0" {
		t.Errorf("~/.ssh must appear empty (tmpfs mask), got %q entries", strings.TrimSpace(out))
	}
}

// Issue #302: a granted symlink inside another grant (/usr/lib64 -> lib
// under /usr) crashed bwrap >= 0.12 ("Can't mount on symlink destination").
// The sandbox must start and the path must still resolve.
func TestIntegrationNestedSymlinkGrant(t *testing.T) {
	requireBwrap(t)
	home := stagedHome(t)
	usr := filepath.Join(home, "usr")
	if err := os.MkdirAll(filepath.Join(usr, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(usr, "lib", "libc.so"), []byte("LIBC"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkAt(t, "lib", filepath.Join(usr, "lib64"))

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Read: []string{home, filepath.Join(usr, "lib64")}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out, code := runBwrapped(t, g, "cat", filepath.Join(usr, "lib64", "libc.so"))
	if code != 0 || !strings.Contains(out, "LIBC") {
		t.Errorf("nested symlinked grant unreadable (exit %d): %s", code, out)
	}
}

// A protected symlink inside the workdir can't be masked on bwrap >= 0.12.
// omac must say so and name the path instead of passing on bwrap's error;
// older bwrap still masks it, so there the launch must go ahead.
func TestIntegrationSymlinkDestinationError(t *testing.T) {
	requireBwrap(t)
	g := linuxTestGrants(t)
	g.NetworkMode = sandboxprofile.ModeOpen // no Landlock needed for this check
	env := filepath.Join(g.Workdir, ".env")
	symlinkAt(t, "shared.env", env)
	g.ProtectedPaths = append(g.ProtectedPaths, env)
	_, err := BuildChildArgv(g, []string{"true"})
	t.Logf("launch error: %v", err)
	if !bwrapRefusesSymlinkDest() {
		if err != nil {
			t.Errorf("older bwrap masks the symlink, launch must go ahead: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), env) || !strings.Contains(err.Error(), "override_deny") {
		t.Errorf("want an error naming %s and the fix, got: %v", env, err)
	}
}

// A protected symlink granted on its own (e.g. ~/.netrc -> dotfiles/netrc)
// is not a mount onto a symlink: bwrap creates a plain file for the grant,
// and the mask goes on top of that. It must start on every bwrap and stay
// masked.
func TestIntegrationStandaloneProtectedSymlinkGrant(t *testing.T) {
	requireBwrap(t)
	g := linuxTestGrants(t)
	g.NetworkMode = sandboxprofile.ModeOpen // no Landlock needed for this check
	dotfiles := t.TempDir()
	if err := os.WriteFile(filepath.Join(dotfiles, "netrc"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	netrc := filepath.Join(t.TempDir(), ".netrc")
	symlinkAt(t, filepath.Join(dotfiles, "netrc"), netrc)
	g.ReadPaths = append(g.ReadPaths, netrc)
	g.ProtectedPaths = append(g.ProtectedPaths, netrc)
	if _, err := BuildChildArgv(g, []string{"true"}); err != nil {
		t.Fatalf("standalone protected symlink grant refused: %v", err)
	}
	out, _ := runBwrapped(t, g, "cat", netrc)
	if strings.Contains(out, "symlink destination") || strings.Contains(out, "SECRET") {
		t.Errorf("want a sandbox that starts with the secret masked, got: %s", out)
	}
}

// TestIntegrationProtectedMarkerLaunchAndContent guards the regression
// where the marker bind sources were deleted before bwrap exec: with
// DenialText set and a protected path present, the sandbox must still
// launch, the masked file must expose the marker text, and the masked
// directory must show the .omac-denied notice instead of its contents.
func TestIntegrationProtectedMarkerLaunchAndContent(t *testing.T) {
	requireBwrap(t)
	wd := t.TempDir()
	secretFile := filepath.Join(wd, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretDir := filepath.Join(wd, "secretdir")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretDir, "key"), []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}

	const marker = "DENIED-MARKER-XYZ"
	// ResolveGrants provides the system baseline (so /bin/cat resolves in
	// the namespace) and the workdir grant that shadows the protected
	// paths; augment it with the denial text and our protected entries.
	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.DenialText = marker + "\n"
	g.ProtectedPaths = append(g.ProtectedPaths, secretFile, secretDir)
	cleanup, err := g.prepareMarkers()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// Protected file: reading it yields the marker, not the secret (and
	// the sandbox launched — code 0 is itself the regression guard).
	out, code := runBwrapped(t, g, "/bin/cat", secretFile)
	if code != 0 {
		t.Fatalf("sandbox failed to launch reading masked file (code %d): %s", code, out)
	}
	if !strings.Contains(out, marker) || strings.Contains(out, "TOPSECRET") {
		t.Errorf("masked file content = %q; want marker, not secret", out)
	}

	// Protected dir: it shows only the .omac-denied notice; the real key
	// is gone.
	out, code = runBwrapped(t, g, "/bin/cat", filepath.Join(secretDir, markerDirFileName))
	if code != 0 || !strings.Contains(out, marker) {
		t.Errorf("marker-dir notice = %q (code %d); want marker text", out, code)
	}
	if _, code := runBwrapped(t, g, "/bin/cat", filepath.Join(secretDir, "key")); code == 0 {
		t.Error("masked directory still exposes its original contents")
	}
}

// TestIntegrationMaskedShellConfigSourcesCleanly is the end-to-end form
// of #213: with $HOME as the workdir, ~/.profile is mounted and masked,
// so every login shell inside the sandbox sources the marker. A marker
// of plain prose hung there forever (its "POST ..." line runs
// libwww-perl's lwp-request, which blocks on stdin) and spewed
// command-not-found. The masked file must still hide its real contents.
func TestIntegrationMaskedShellConfigSourcesCleanly(t *testing.T) {
	requireBwrap(t)
	if _, err := exec.LookPath("bash"); err != nil {
		skipOrFailCI(t, "bash not installed: %v", err)
	}
	home := t.TempDir() // stands in for $HOME as the workdir
	profile := filepath.Join(home, ".profile")
	if err := os.WriteFile(profile, []byte("export TOPSECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, home, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.DenialText = sandboxdeny.Default().MarkerFile
	g.ProtectedPaths = append(g.ProtectedPaths, profile)
	cleanup, err := g.prepareMarkers()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// The stub POST stands in for libwww-perl's lwp-request so the hang
	// reproduces on hosts without it installed.
	stub := postStubDir(t)
	script := "export HOME=" + home + "; export OMAC_BASE=http://127.0.0.1:9; " +
		"export PATH=" + stub + ":$PATH; bash -lc 'echo REACHED'"
	out, code, finished := runBwrappedShell(t, g, 30*time.Second, script)
	if !finished {
		t.Fatalf("login shell hung on the masked ~/.profile: %s", out)
	}
	if code != 0 || !strings.Contains(out, "REACHED") {
		t.Errorf("login shell exit %d, output %q; want 0 and REACHED", code, out)
	}
	if strings.Contains(out, "command not found") {
		t.Errorf("marker executed as shell commands: %q", out)
	}
	if strings.Contains(out, "TOPSECRET") {
		t.Errorf("masked ~/.profile leaked its real contents: %q", out)
	}
}

// TestIntegrationOverrideDenyGrantsAccess proves the documented
// filesystem.override_deny escape hatch (README's Docker-socket / cloud
// creds recipe) actually works through a real bwrap sandbox, not just
// at the Grants-struct level (TestResolveGrantsOverrideDeny in
// grants_test.go only checks ProtectedPaths no longer contains the
// entry).
func TestIntegrationOverrideDenyGrantsAccess(t *testing.T) {
	requireBwrap(t)
	home := stagedHome(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{
			Read:         []string{home},
			OverrideDeny: []string{sshDir},
		},
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, code := runBwrapped(t, g, "/bin/sh", "-c", "ls -A "+sshDir+" | wc -l")
	if code != 0 {
		t.Errorf("override_deny should punch a hole granting ~/.ssh access, got exit %d: %s", code, out)
	}
}

func TestIntegrationStage2LandlockPorts(t *testing.T) {
	requireBwrap(t)
	if !LandlockNetSupported() {
		t.Skipf("Landlock ABI %d < 4", LandlockABI())
	}
	// Spin up two local servers: one on an allowed port, one not.
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "allowed-ok")
	}))
	defer allowed.Close()
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer blocked.Close()
	allowedPort := allowed.Listener.Addr().(*net.TCPAddr).Port
	blockedPort := blocked.Listener.Addr().(*net.TCPAddr).Port

	// Build the omac binary: stage2 must be a real `omac sandbox stage2`
	// invocation (the test binary cannot stand in for it).
	omac := testbuild.Omac(t)

	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Network: sandboxprofile.Network{
			Mode:     sandboxprofile.ModeFiltered,
			OpenPort: []int{allowedPort},
		},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Read access to the omac binary dir + curl deps come from baseline.
	g.ReadPaths = append(g.ReadPaths, filepath.Dir(omac))

	stage2 := []string{omac, "sandbox", "stage2"}
	stage2 = append(stage2, Stage2Args(g)...)

	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}
	run := func(port int) int {
		argvTail := append(append([]string{}, stage2...), "--", curl, "-sS", "--max-time", "3",
			fmt.Sprintf("http://127.0.0.1:%d/", port))
		argv, err := BuildBwrapArgv(g, argvTail)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return ee.ExitCode()
			}
			t.Fatalf("exec: %v (%s)", err, out)
		}
		return 0
	}
	if code := run(allowedPort); code != 0 {
		t.Errorf("allowed port %d unreachable, exit %d", allowedPort, code)
	}
	if code := run(blockedPort); code == 0 {
		t.Errorf("blocked port %d reachable", blockedPort)
	}
}

// A range grant reaches Landlock as one rule per port. Sibling of
// TestIntegrationStage2LandlockPorts, which covers a single open_port.
func TestIntegrationStage2LandlockPortRange(t *testing.T) {
	requireBwrap(t)
	if !LandlockNetSupported() {
		t.Skipf("Landlock ABI %d < 4", LandlockABI())
	}
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "allowed-ok")
	}))
	defer allowed.Close()
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer blocked.Close()
	allowedPort := allowed.Listener.Addr().(*net.TCPAddr).Port
	blockedPort := blocked.Listener.Addr().(*net.TCPAddr).Port

	rangeEnd := min(allowedPort+2, 65535)
	if blockedPort >= allowedPort && blockedPort <= rangeEnd {
		t.Skipf("blocked port %d falls inside the test range %d-%d", blockedPort, allowedPort, rangeEnd)
	}

	// Build the omac binary: stage2 must be a real `omac sandbox stage2`
	// invocation (the test binary cannot stand in for it).
	omac := testbuild.Omac(t)

	wd := t.TempDir()
	p, err := sandboxprofile.Parse([]byte(fmt.Sprintf(
		`{"workdir": {"access": "readwrite"}, "network": {"mode": "filtered", "allow_tcp_connect": ["%d-%d"]}}`,
		allowedPort, rangeEnd)))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Network.AllowTCPConnect) != rangeEnd-allowedPort+1 {
		t.Fatalf("range expanded to %d ports, want %d", len(p.Network.AllowTCPConnect), rangeEnd-allowedPort+1)
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Read access to the omac binary dir + curl deps come from baseline.
	g.ReadPaths = append(g.ReadPaths, filepath.Dir(omac))

	stage2 := []string{omac, "sandbox", "stage2"}
	stage2 = append(stage2, Stage2Args(g)...)

	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}
	run := func(port int) int {
		argvTail := append(append([]string{}, stage2...), "--", curl, "-sS", "--max-time", "3",
			fmt.Sprintf("http://127.0.0.1:%d/", port))
		argv, err := BuildBwrapArgv(g, argvTail)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return ee.ExitCode()
			}
			t.Fatalf("exec: %v (%s)", err, out)
		}
		return 0
	}
	if code := run(allowedPort); code != 0 {
		t.Errorf("allowed port %d unreachable, exit %d", allowedPort, code)
	}
	if code := run(blockedPort); code == 0 {
		t.Errorf("blocked port %d reachable", blockedPort)
	}
}

// TestIntegrationDeniedFileInGrantedDir is the bubblewrap half of #347: a file
// denied inside a read+write dir grant (the opencode harness's service.json) is
// masked by a read-only bind. Its content is hidden, writes fail, and rename,
// symlink replacement and removal fail because the path is a mount point.
// bwrap masks only paths that exist at launch, so unlike Seatbelt this covers
// a file that exists when the session starts.
func TestIntegrationDeniedFileInGrantedDir(t *testing.T) {
	requireBwrap(t)
	for _, marker := range []bool{false, true} {
		name := "dev-null mask"
		if marker {
			name = "denial marker"
		}
		t.Run(name, func(t *testing.T) {
			fx, g := newDenyFileFixture(t, true)
			if marker {
				g.DenialText = "denied by omac\n"
				cleanup, err := g.prepareMarkers()
				if err != nil {
					t.Fatal(err)
				}
				defer cleanup()
			}
			out, _ := runBwrapped(t, g, "/bin/sh", "-c", fx.probeScript())
			fx.check(t, out, true)
		})
	}
}

// TestIntegrationSocketWithoutFolderGrant: the builtin launcher grants the
// facade socket and not the runtime directory around it. Inside the sandbox
// that folder exists only as the place the socket is mounted at.
func TestIntegrationSocketWithoutFolderGrant(t *testing.T) {
	requireBwrap(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	dir, sock, log := runtimeFolderWithSocket(t)
	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Allow: []string{sock}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}

	out, code := runBwrapped(t, g, "curl", "-sS", "--noproxy", "*", "--max-time", "3", "--unix-socket", sock, "http://x/")
	if code != 0 || !strings.Contains(out, "facade-reached") {
		t.Errorf("the session cannot reach the socket without a grant on its folder: exit %d\n%s", code, out)
	}
	if out, _ := runBwrapped(t, g, "ls", dir); strings.Contains(out, "logs") {
		t.Errorf("the session sees the sidecar logs folder:\n%s", out)
	}
	if out, code := runBwrapped(t, g, "cat", log); code == 0 {
		t.Errorf("the session read a sidecar log:\n%s", out)
	}
}
