//go:build darwin

package sandboxrun

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestMicroVMExportsTakeOnlyTheProfilesGrants(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(base, "work")
	cfg := filepath.Join(base, "cfg")
	docs := filepath.Join(base, "docs")
	file := filepath.Join(base, "token.txt")
	for _, d := range []string{work, cfg, docs} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(file, []byte("x"), 0o644)

	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{
			Allow: []string{cfg, file},
			Read:  []string{docs, cfg, filepath.Join(base, "missing")},
		},
	}
	exports, skipped, err := microVMExports(p, work)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]fsserver.Access{}
	for _, e := range exports {
		got[e.HostPath] = e.Access
	}
	want := map[string]fsserver.Access{work: fsserver.ReadWrite, cfg: fsserver.ReadWrite, docs: fsserver.ReadOnly}
	if len(got) != len(want) {
		t.Fatalf("exports = %v, want %v", got, want)
	}
	for path, access := range want {
		if a, ok := got[path]; !ok || a != access {
			t.Errorf("%s: %v (present %v), want %v", path, a, ok, access)
		}
	}
	if !slices.Equal(skipped, []string{file}) {
		t.Errorf("skipped = %v, want the single file", skipped)
	}
	for _, e := range exports {
		if strings.HasPrefix(e.HostPath, "/System") || strings.HasPrefix(e.HostPath, "/usr") {
			t.Errorf("system path exported: %s", e.HostPath)
		}
	}
}

func TestMicroVMExportsMountParentsFirst(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	parent := filepath.Join(base, "a")
	child := filepath.Join(parent, "b")
	os.MkdirAll(child, 0o755)
	p := &sandboxprofile.Profile{Filesystem: sandboxprofile.Filesystem{Allow: []string{child, parent}}}
	exports, _, err := microVMExports(p, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(exports) != 2 || exports[0].HostPath != parent || exports[1].HostPath != child {
		t.Fatalf("order: %+v", exports)
	}
	if exports[0].Name == exports[1].Name {
		t.Fatal("export names are not unique")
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
	})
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
		Filesystem: sandboxprofile.Filesystem{Write: []string{"/x"}},
		Network:    sandboxprofile.Network{Enforcement: sandboxprofile.EnforceEnvOnly},
	}
	err := checkMicroVMProfile(p, &Grants{AllowTCPConnect: []int{22}}, true)
	if err == nil {
		t.Fatal("unsupported settings accepted")
	}
	for _, want := range []string{"--learn", "env-only", "filesystem.write", "allow_tcp_connect"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if err := checkMicroVMProfile(&sandboxprofile.Profile{}, &Grants{}, false); err != nil {
		t.Fatalf("plain profile refused: %v", err)
	}
}
