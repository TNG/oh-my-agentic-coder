//go:build darwin

package sandboxrun

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// exportsOf maps host path to access, with files marked by a "file " prefix.
func exportsOf(t *testing.T, exports []fsserver.Export) map[string]string {
	t.Helper()
	names := map[string]bool{}
	got := map[string]string{}
	for _, e := range exports {
		if names[e.Name] {
			t.Fatalf("export name %q used twice", e.Name)
		}
		names[e.Name] = true
		access := map[fsserver.Access]string{fsserver.ReadOnly: "ro", fsserver.ReadWrite: "rw", fsserver.WriteOnly: "wo"}[e.Access]
		if e.File {
			access = "file " + access
		}
		got[e.HostPath] = access
	}
	return got
}

func TestMicroVMExportsTakeOnlyTheProfilesGrants(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(base, "work")
	cfg := filepath.Join(base, "cfg")
	docs := filepath.Join(base, "docs")
	logs := filepath.Join(base, "logs")
	file := filepath.Join(base, "token.txt")
	sockDir := filepath.Join(base, "sock")
	for _, d := range []string{work, cfg, docs, logs, sockDir} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(file, []byte("x"), 0o644)
	sock := filepath.Join(sockDir, "f.sock")
	os.WriteFile(sock, nil, 0o600) // stands in for the facade socket

	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{
			Allow: []string{cfg, file, sock},
			Read:  []string{docs, cfg, sockDir, filepath.Join(base, "missing")},
			Write: []string{logs},
		},
	}
	exports, skipped, err := microVMExports(p, work, []string{sock, sockDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := exportsOf(t, exports)
	want := map[string]string{work: "rw", cfg: "rw", docs: "ro", logs: "wo", file: "file rw"}
	if len(got) != len(want) {
		t.Fatalf("exports = %v, want %v", got, want)
	}
	for path, access := range want {
		if got[path] != access {
			t.Errorf("%s: %q, want %q", path, got[path], access)
		}
	}
	if len(skipped) != 0 {
		t.Errorf("skipped = %v", skipped)
	}
}

// Access is the union of all grants covering a path, as under Seatbelt;
// a grant that adds nothing to its folder's is not exported again.
func TestMicroVMExportsUnionWithEnclosingFolders(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	ro := filepath.Join(base, "ro")
	roChildWO := filepath.Join(ro, "drop")
	roChildRO := filepath.Join(ro, "same")
	rw := filepath.Join(base, "rw")
	rwChildRO := filepath.Join(rw, "sub")
	rwFile := filepath.Join(rw, "f.txt")
	roFile := filepath.Join(ro, "g.txt")
	for _, d := range []string{roChildWO, roChildRO, rwChildRO} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(rwFile, nil, 0o644)
	os.WriteFile(roFile, nil, 0o644)

	p := &sandboxprofile.Profile{Filesystem: sandboxprofile.Filesystem{
		Allow: []string{rw, roFile},
		Read:  []string{ro, roChildRO, rwChildRO, rwFile},
		Write: []string{roChildWO},
	}}
	exports, _, err := microVMExports(p, base, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := exportsOf(t, exports)
	want := map[string]string{ro: "ro", rw: "rw", roChildWO: "rw", roFile: "file rw"}
	if len(got) != len(want) {
		t.Fatalf("exports = %v, want %v", got, want)
	}
	for path, access := range want {
		if got[path] != access {
			t.Errorf("%s: %q, want %q", path, got[path], access)
		}
	}
	// Folders before files, parents before children.
	var order []string
	for _, e := range exports {
		order = append(order, e.HostPath)
	}
	if !slices.Equal(order, []string{ro, rw, roChildWO, roFile}) {
		t.Fatalf("order = %v", order)
	}
}

// Sockets and pipes cannot be served; a named pipe stands in for both.
func TestMicroVMExportsSkipSpecialFiles(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	pipe := filepath.Join(base, "p")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &sandboxprofile.Profile{Filesystem: sandboxprofile.Filesystem{Allow: []string{pipe}}}
	exports, skipped, err := microVMExports(p, base, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(exports) != 0 || !slices.Equal(skipped, []string{pipe}) {
		t.Fatalf("exports %+v, skipped %v", exports, skipped)
	}
}

func TestFacadeTargetsFromEnvironment(t *testing.T) {
	addr, port, socket := facadeTargets([]string{
		"PATH=/bin", "OMAC_BASE=http://127.0.0.1:61234", "OMAC_SOCKET=/var/folders/x/omac/f.sock",
	})
	if addr != "127.0.0.1:61234" || port != 61234 || socket != "/var/folders/x/omac/f.sock" {
		t.Fatalf("got %q %d %q", addr, port, socket)
	}
	if addr, _, _ := facadeTargets([]string{"OMAC_BASE=http://example.org:80"}); addr != "" {
		t.Fatalf("non-loopback facade accepted: %q", addr)
	}
}

func TestGuestEnvReplacesHostOnlyVariables(t *testing.T) {
	env := guestEnv([]string{
		"PATH=/opt/homebrew/bin:/usr/bin", "TMPDIR=/var/folders/x/T/", "HOME=/Users/me",
		"OPENCODE_PTY_SOCKET_DIR=/tmp/omac-pty-1", "HTTPS_PROXY=http://omac:t@127.0.0.1:5000",
	}, "")
	joined := strings.Join(env, "\n")
	for _, want := range []string{"PATH=" + guestPath, "TMPDIR=/tmp", "HOME=/Users/me", "HTTPS_PROXY=http://omac:t@127.0.0.1:5000", "TERM=xterm-256color"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	for _, gone := range []string{"/opt/homebrew", "/var/folders", "OPENCODE_PTY_SOCKET_DIR"} {
		if strings.Contains(joined, gone) {
			t.Errorf("host-only %q kept in:\n%s", gone, joined)
		}
	}
}

func TestCheckMicroVMProfileNamesUnsupportedSettings(t *testing.T) {
	p := &sandboxprofile.Profile{
		Network: sandboxprofile.Network{Enforcement: sandboxprofile.EnforceEnvOnly},
	}
	err := checkMicroVMProfile(p, true)
	if err == nil {
		t.Fatal("unsupported settings accepted")
	}
	for _, want := range []string{"--learn", "env-only"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if err := checkMicroVMProfile(&sandboxprofile.Profile{}, false); err != nil {
		t.Fatalf("plain profile refused: %v", err)
	}
}

func TestMicroVMSettingsPrecedence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	for _, v := range []string{"OMAC_MICROVM_IMAGE", "OMAC_VFKIT", "OMAC_MICROVM_CPUS", "OMAC_MICROVM_MEMORY_MIB"} {
		t.Setenv(v, "")
	}
	s, err := resolveMicroVMSettings(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cacheDisks := filepath.Join(home, ".local/share/omac/microvm-cache")
	downloads := filepath.Join(home, ".cache/omac/microvm/images")
	want := microVMSettings{ImageDir: filepath.Join(home, ".local/share/omac/microvm"), CPUs: 4, MemoryMiB: 6144, Vfkit: "vfkit",
		CacheDiskGiB: 64, CacheConflict: "error", CacheDisksDir: cacheDisks, DownloadsDir: downloads}
	if s != want {
		t.Fatalf("defaults = %+v, want %+v", s, want)
	}

	cfg := filepath.Join(home, ".config", "omac", "config.yaml")
	os.MkdirAll(filepath.Dir(cfg), 0o755)
	os.WriteFile(cfg, []byte("sandbox:\n  microvm:\n    image: ~/vm\n    cpus: 2\n    memory_mib: 2048\n"), 0o644)
	t.Setenv("OMAC_MICROVM_CPUS", "8")
	s, err = resolveMicroVMSettings(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want = microVMSettings{ImageDir: filepath.Join(home, "vm"), CPUs: 8, MemoryMiB: 2048, Vfkit: "vfkit",
		CacheDiskGiB: 64, CacheConflict: "error", CacheDisksDir: cacheDisks, ImageExplicit: true, DownloadsDir: downloads}
	if s != want {
		t.Fatalf("config with env override = %+v, want %+v", s, want)
	}

	t.Setenv("OMAC_MICROVM_MEMORY_MIB", "lots")
	if _, err := resolveMicroVMSettings(t.TempDir()); err == nil || !strings.Contains(err.Error(), "OMAC_MICROVM_MEMORY_MIB") {
		t.Fatalf("invalid variable: err = %v", err)
	}
}

// The file server walks write-only folders, so its own Seatbelt profile
// must let it read them; fsserver.WriteOnly keeps contents from the guest.
func TestFileServerConfinementLetsTheServerReadWriteOnlyFolders(t *testing.T) {
	logs, _ := filepath.EvalSymlinks(t.TempDir())
	g := &Grants{Workdir: logs, WritePaths: []string{logs}}
	argv, _, err := FileServerConfinement(&sandboxprofile.Profile{}, g, []string{logs}, []string{"/bin/true"})
	if err != nil {
		t.Skip("no Seatbelt here:", err)
	}
	profile := argv[slices.Index(argv, "-p")+1]
	if !strings.Contains(profile, `(allow file-read* (subpath "`+logs+`"))`) {
		t.Fatalf("profile does not let the server read %s:\n%s", logs, profile)
	}
	if len(g.WritePaths) != 1 || len(g.AllowPaths) != 0 {
		t.Fatalf("the caller's grants changed: %+v", g)
	}
}

func TestGuestEnvMovesTheToolCacheToTheCacheDisk(t *testing.T) {
	cache := "/Users/me/.cache/omac/abc"
	env := guestEnv([]string{
		"OMAC_CACHE_DIR=" + cache, "GOCACHE=" + cache + "/go-build", "UV_TOOL_BIN_DIR=" + cache + "/uv/bin",
		"OTHER=" + cache + "x/not-below",
	}, cache)
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"OMAC_CACHE_DIR=/var/cache/omac/tools", "GOCACHE=/var/cache/omac/tools/go-build",
		"PATH=" + guestPath + ":/var/cache/omac/tools/uv/bin", "OTHER=" + cache + "x/not-below",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestToolCacheDirFromEnvironment(t *testing.T) {
	if dir, persistent := toolCacheDir([]string{"OMAC_CACHE_DIR=/c", "OMAC_CACHE_MODE=persistent"}); dir != "/c" || !persistent {
		t.Fatalf("got %q %v", dir, persistent)
	}
	if _, persistent := toolCacheDir([]string{"OMAC_CACHE_DIR=/c", "OMAC_CACHE_MODE=ephemeral"}); persistent {
		t.Fatal("ephemeral cache treated as persistent")
	}
}

func TestCacheDiskConflictFallsBackOnlyWhenConfigured(t *testing.T) {
	s := microVMSettings{CacheDisksDir: t.TempDir(), CacheDiskGiB: 4, CacheConflict: "error"}
	first, err := openMicroVMCacheDisk(s, "/c", true, io.Discard)
	if err != nil || first == nil {
		t.Fatalf("first: %v, %v", first, err)
	}
	defer first.Close()
	if _, err := openMicroVMCacheDisk(s, "/c", true, io.Discard); err == nil {
		t.Fatal("second session got the same disk")
	}
	s.CacheConflict = "temporary"
	var notice strings.Builder
	if d, err := openMicroVMCacheDisk(s, "/c", true, &notice); err != nil || d != nil || !strings.Contains(notice.String(), "temporary") {
		t.Fatalf("temporary fallback: %v, %v, %q", d, err, notice.String())
	}
	if d, err := openMicroVMCacheDisk(s, "/other-scope", true, io.Discard); err != nil || d == nil || d.Path == first.Path {
		t.Fatalf("another scope: %v, %v", d, err)
	} else {
		d.Close()
	}
}

func TestHostPortsForGuestLeaveListenPortsToTheGuest(t *testing.T) {
	// 7000: facade; 4096: the harness server (open and listen); 5432: a host database.
	got := hostPortsForGuest([]int{7000, 4096, 5432}, []int{4096}, 7000)
	if !slices.Equal(got, []int{5432}) {
		t.Fatalf("got %v", got)
	}
}

func TestVfkitStrictProfileDeniesByDefault(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	vfkit := filepath.Join(dir, "vfkit")
	os.WriteFile(vfkit, []byte("#!/bin/sh\n"), 0o755)
	build, err := vfkitConfinement("", vfkit, "/Users/me/.local/share/omac/microvm", "/Users/me/.local/share/omac/microvm-cache/x.img")
	if err != nil {
		t.Fatal(err)
	}
	cmd := build("/private/tmp/omac-vm-1")
	if cmd[0] != sandboxExecPath || cmd[1] != "-p" || cmd[3] != vfkit {
		t.Fatalf("command %q", cmd)
	}
	profile := cmd[2]
	for _, want := range []string{
		"(deny default)",
		`(allow file-read* (subpath "/Users/me/.local/share/omac/microvm"))`,
		`(allow file-read* file-write* (literal "/Users/me/.local/share/omac/microvm-cache/x.img"))`,
		`(allow file-read* file-write* (subpath "/private/tmp/omac-vm-1"))`,
		`(remote unix-socket (path-literal "/private/tmp/omac-vm-1/files.sock"))`,
		`(remote unix-socket (path-literal "/private/tmp/omac-vm-1/session.sock"))`,
		`(xpc-service-name-regex #"^com\.apple\.Virtualization\.")`,
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("profile lacks %s:\n%s", want, profile)
		}
	}
	for _, forbidden := range []string{"(allow default)", "(remote ip", "(allow network*", `(subpath "/Users")`} {
		if strings.Contains(profile, forbidden) {
			t.Errorf("profile contains %s:\n%s", forbidden, profile)
		}
	}
}

func TestVfkitSandboxModes(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	vfkit := filepath.Join(dir, "vfkit")
	os.WriteFile(vfkit, []byte("#!/bin/sh\n"), 0o755)
	compat, err := vfkitConfinement("compat", vfkit, "/img", "")
	if err != nil {
		t.Fatal(err)
	}
	if p := compat("/tmp/s")[2]; !strings.Contains(p, "(allow default)") || !strings.Contains(p, "(deny network-outbound (remote ip))") {
		t.Fatalf("compat profile:\n%s", p)
	}
	if off, err := vfkitConfinement("off", vfkit, "/img", ""); err != nil || off != nil {
		t.Fatalf("off: got a command builder (%v), %v", off != nil, err)
	}
	if _, err := vfkitConfinement("loose", vfkit, "/img", ""); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

// A protected folder (OpenCode Desktop's data, say) stays hidden even
// when the profile grants it, as under Seatbelt.
func TestMicroVMExportsLeaveOutProtectedPaths(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	desktop := filepath.Join(base, "Library", "Application Support", "ai.opencode.desktop")
	inside := filepath.Join(desktop, "sub")
	other := filepath.Join(base, "other")
	for _, d := range []string{inside, other} {
		os.MkdirAll(d, 0o755)
	}
	p := &sandboxprofile.Profile{Filesystem: sandboxprofile.Filesystem{Allow: []string{desktop, inside, other}}}
	exports, _, err := microVMExports(p, base, nil, []string{desktop})
	if err != nil {
		t.Fatal(err)
	}
	got := exportsOf(t, exports)
	if len(got) != 1 || got[other] != "rw" {
		t.Fatalf("exports = %v, want only %s", got, other)
	}
}

func TestHostPathAliasesCoverMacOSPrivateFolders(t *testing.T) {
	if got := hostPathAliases("/private/tmp/omac-e2e-x/project"); !slices.Equal(got, []string{"/tmp/omac-e2e-x/project"}) {
		t.Fatalf("got %v", got)
	}
	// /tmp is a symlink on macOS: the written form gains the resolved one.
	dir, err := os.MkdirTemp("/tmp", "omac-alias")
	if err != nil {
		t.Skip("no /tmp here:", err)
	}
	defer os.RemoveAll(dir)
	if got := hostPathAliases(dir); !slices.Contains(got, "/private"+dir) {
		t.Fatalf("got %v", got)
	}
}
