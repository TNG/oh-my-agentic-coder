package sandboxrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func baseGrants() *Grants {
	return &Grants{
		Workdir:         "/work",
		ReadPaths:       []string{"/usr/lib", "/cfg/readonly"},
		WritePaths:      []string{"/scratch"},
		AllowPaths:      []string{"/work"},
		ProtectedPaths:  []string{"/home/u/.ssh", "/home/u/.netrc"},
		NetworkMode:     sandboxprofile.ModeFiltered,
		ProxyPort:       54321,
		ListenPorts:     []int{4097},
		AllowTCPConnect: []int{22},
		OpenPorts:       []int{49152},
		UnixSockets:     []string{"/tmp/omac-x/bridge.sock"},
	}
}

func TestSBPLBaselineStructure(t *testing.T) {
	p := GenerateSBPL(baseGrants())
	for _, want := range []string{
		"(version 1)",
		"(deny default)",
		"(allow process-exec*)",
		"(allow process-fork)",
		"(allow process-info* (target self))",
		"(allow signal (target same-sandbox))",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("profile missing %q", want)
		}
	}
}

func TestSBPLKeychainDenied(t *testing.T) {
	p := GenerateSBPL(baseGrants())
	for _, svc := range []string{
		"com.apple.securityd",
		"com.apple.security.keychaind",
		"com.apple.secd",
		"com.apple.security.agent",
	} {
		if !strings.Contains(p, `(deny mach-lookup (global-name "`+svc+`"))`) {
			t.Errorf("keychain daemon %s not denied", svc)
		}
	}
	// securityd's SecurityServer service is needed for TLS certificate
	// trust (#340); denying it breaks Secure Transport clients.
	if strings.Contains(p, `"com.apple.SecurityServer"`) {
		t.Error("com.apple.SecurityServer must stay reachable for TLS trust evaluation")
	}
}

func TestSBPLKeychainFilesDeniedByName(t *testing.T) {
	// With securityd reachable, a readable keychain file anywhere (e.g.
	// /tmp/signing.keychain-db) would be decryptable, so keychain files
	// are denied by name after every allow. Apple's root store is the
	// one exception and must come after the deny to win.
	p := GenerateSBPL(baseGrants())
	deny := `(deny file-read* (regex #"\.[kK][eE][yY][cC][hH][aA][iI][nN](-[dD][bB])?$"))`
	roots := `(allow file-read* (subpath "/System/Library/Keychains"))`
	di, ri := strings.Index(p, deny), strings.Index(p, roots)
	if di < 0 || ri < 0 {
		t.Fatalf("keychain name deny or root-store allow missing:\n%s", p)
	}
	if di < strings.Index(p, `(allow file-read* (subpath "/work"))`) {
		t.Error("keychain name deny must come after the grant allows")
	}
	if ri < di {
		t.Error("root-store allow must come after the keychain name deny")
	}
	if !strings.Contains(p, `(deny file-write* (regex #"\.[kK][eE][yY][cC][hH][aA][iI][nN](-[dD][bB])?$"))`) {
		t.Error("keychain files must not be writable either")
	}
}

func TestSBPLFilesystemRules(t *testing.T) {
	p := GenerateSBPL(baseGrants())
	for _, want := range []string{
		`(allow file-read* (subpath "/usr/lib"))`,
		`(allow file-read* (subpath "/cfg/readonly"))`,
		`(allow file-read* (subpath "/work"))`,  // allow => readable
		`(allow file-write* (subpath "/work"))`, // allow => writable
		`(allow file-write* (subpath "/scratch"))`,
		`(deny file-read* (subpath "/home/u/.ssh"))`,
		`(deny file-write* (subpath "/home/u/.netrc"))`,
		`(allow file-map-executable (subpath "/usr/lib"))`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("profile missing %q", want)
		}
	}
	// Write-only paths must not be readable.
	if strings.Contains(p, `(allow file-read* (subpath "/scratch"))`) {
		t.Error("write-only path must not get a read rule")
	}
	// file-map-executable must not cover write-only paths.
	if strings.Contains(p, `(allow file-map-executable (subpath "/scratch"))`) {
		t.Error("write-only path must not be mappable executable")
	}
}

func TestSBPLNetworkFiltered(t *testing.T) {
	p := GenerateSBPL(baseGrants())
	for _, want := range []string{
		"(deny network*)",
		`(allow network-outbound (remote tcp "localhost:54321"))`, // proxy
		`(allow network-outbound (remote tcp "*:22"))`,            // allow_tcp_connect
		`(allow network-outbound (remote tcp "localhost:49152"))`, // open_port
		"(allow network-bind)",                                    // listen/open present
		"(allow network-inbound)",
		`(allow network-outbound (literal "/tmp/omac-x/bridge.sock"))`, // unix socket
		`(allow network-outbound (literal "/private/var/run/mDNSResponder"))`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("profile missing %q", want)
		}
	}
	denyPos := strings.Index(p, "(deny network*)")
	proxyPos := strings.Index(p, `(allow network-outbound (remote tcp "localhost:54321"))`)
	if denyPos > proxyPos {
		t.Error("(deny network*) must precede the targeted allows")
	}
}

func TestSBPLNetworkBlocked(t *testing.T) {
	g := baseGrants()
	g.NetworkMode = sandboxprofile.ModeBlocked
	g.ProxyPort = 0
	p := GenerateSBPL(g)
	if !strings.Contains(p, "(deny network*)") {
		t.Error("blocked mode must deny network*")
	}
	if strings.Contains(p, `remote tcp "*:22"`) {
		t.Error("blocked mode must not include allow_tcp_connect rules")
	}
	if strings.Contains(p, "(allow network-bind)") {
		t.Error("blocked mode must not allow bind")
	}
	// Unix sockets still allowed (granted socket files).
	if !strings.Contains(p, `(allow network-outbound (literal "/tmp/omac-x/bridge.sock"))`) {
		t.Error("granted unix socket must stay allowed in blocked mode")
	}
}

func TestSBPLNetworkOpen(t *testing.T) {
	g := baseGrants()
	g.NetworkMode = sandboxprofile.ModeOpen
	p := GenerateSBPL(g)
	if !strings.Contains(p, "(allow network*)") {
		t.Error("open mode must allow network*")
	}
	if strings.Contains(p, "(deny network*)") {
		t.Error("open mode must not deny network*")
	}
}

func TestSBPLNetworkFilteredEnvOnly(t *testing.T) {
	g := baseGrants()
	g.Enforcement = sandboxprofile.EnforceEnvOnly
	p := GenerateSBPL(g)
	// env-only mirrors the Linux escape hatch (no --enforce): the kernel
	// imposes no network restriction and filtering rides on the injected
	// HTTP(S)_PROXY env alone. A hard (deny network*) here would — unlike
	// Linux — still block raw sockets such as the Gradle daemon's random
	// loopback port, defeating the documented fallback.
	if !strings.Contains(p, "(allow network*)") {
		t.Error("filtered + env-only must allow network* (no kernel restriction), mirroring Linux")
	}
	if strings.Contains(p, "(deny network*)") {
		t.Error("filtered + env-only must not hard-deny network*")
	}
}

func TestSBPLNoBindWithoutPorts(t *testing.T) {
	g := baseGrants()
	g.ListenPorts = nil
	g.OpenPorts = nil
	p := GenerateSBPL(g)
	if strings.Contains(p, "(allow network-bind)") {
		t.Error("no listen/open ports: bind must stay denied")
	}
}

func TestSBPLUnixSocketDir(t *testing.T) {
	g := baseGrants()
	g.UnixSocketDirs = []string{"/tmp/cc-daemon-502"}
	p := GenerateSBPL(g)
	if !strings.Contains(p, `(allow network-outbound (subpath "/tmp/cc-daemon-502"))`) {
		t.Error("unix socket dir must emit a subpath network-outbound rule for AF_UNIX connect")
	}
}

// The unix-dir grant must stay path-scoped. A path-less unix allow or a root
// subpath would let the sandboxed process connect to EVERY unix socket on the
// host (docker.sock, ssh-agent, the omac facade socket itself) — a real hole.
func TestSBPLUnixSocketDirScoped(t *testing.T) {
	g := baseGrants()
	g.UnixSocketDirs = []string{"/tmp/cc-daemon-502"}
	p := GenerateSBPL(g)
	for _, forbidden := range []string{
		"(allow network-outbound)\n",
		`(allow network-outbound (subpath "/"))`,
		"(allow network*)",
	} {
		if strings.Contains(p, forbidden) {
			t.Errorf("unix-dir grant emitted an over-broad rule: %q", forbidden)
		}
	}
}

// Seatbelt resolves symlinks before matching, so a rule for a dir that
// doesn't exist yet (the daemon mints it after launch) must name the
// canonical path. In production this is the /tmp -> /private/tmp firmlink;
// here an explicit symlink stands in so the test is platform-independent.
func TestSBPLUnixSocketDirCanonicalizesNonexistent(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	realResolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}

	g := baseGrants()
	g.UnixSocketDirs = []string{filepath.Join(link, "cc-daemon-502")} // under the symlink, not yet created
	p := GenerateSBPL(g)
	want := `(allow network-outbound (subpath "` + filepath.Join(realResolved, "cc-daemon-502") + `"))`
	if !strings.Contains(p, want) {
		t.Errorf("expected canonical (symlink-resolved) subpath rule for a not-yet-created dir\nwant: %s\ngot:\n%s", want, p)
	}
}

// macOS creates a missing per-user temp or cache directory through this
// service, outside the sandbox and on the session's behalf.
func TestSBPLDeniesDirhelperLookup(t *testing.T) {
	p := GenerateSBPL(baseGrants())
	allow := strings.Index(p, "(allow mach-lookup)")
	deny := strings.Index(p, `(deny mach-lookup (global-name "com.apple.bsd.dirhelper"))`)
	if deny < 0 {
		t.Fatalf("profile does not deny the dirhelper service:\n%s", p)
	}
	if allow < 0 || deny < allow {
		t.Errorf("the dirhelper deny must follow the general mach-lookup allow (last match wins)")
	}
}

func TestSBPLReadFileIsLiteralAndReadOnly(t *testing.T) {
	g := baseGrants()
	g.ReadFiles = []string{"/t/root/xcrun_db"}
	p := GenerateSBPL(g)

	if want := `(allow file-read* (literal "/t/root/xcrun_db"))`; !strings.Contains(p, want) {
		t.Fatalf("profile lacks %s:\n%s", want, p)
	}
	for _, line := range strings.Split(p, "\n") {
		if strings.Contains(line, "xcrun_db") && (strings.Contains(line, "file-write") || strings.Contains(line, "subpath") || strings.Contains(line, "file-map-executable")) {
			t.Errorf("the file must be readable only, and only itself: %s", line)
		}
		if strings.Contains(line, `(subpath "/t/root")`) {
			t.Errorf("the file's folder got a rule of its own: %s", line)
		}
	}
}

// A rule in one spelling does not match the other: /var/folders is
// /private/var/folders behind a symlink. The file need not exist at launch.
func TestSBPLReadFileCoversBothSpellings(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	realResolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}

	g := baseGrants()
	g.ReadFiles = []string{filepath.Join(link, "xcrun_db")}
	p := GenerateSBPL(g)

	for _, path := range []string{filepath.Join(link, "xcrun_db"), filepath.Join(realResolved, "xcrun_db")} {
		if want := `(allow file-read* (literal "` + path + `"))`; !strings.Contains(p, want) {
			t.Errorf("profile lacks %s", want)
		}
	}
}

// A ReadFiles entry lies in a folder that other programs write to. Whoever
// puts a symlink in the file's place must not get a rule for the link's
// target into the profile of every later session.
func TestSBPLReadFileDoesNotFollowASymlinkInItsPlace(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(base, "outside-secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(base, "shared-temp")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(folder, "xcrun_db")
	if err := os.Symlink(secret, file); err != nil {
		t.Fatal(err)
	}

	g := baseGrants()
	g.ReadFiles = []string{file}
	p := GenerateSBPL(g)

	if strings.Contains(p, secret) {
		t.Errorf("profile names the symlink's target %s", secret)
	}
	if want := `(allow file-read* (literal "` + file + `"))`; !strings.Contains(p, want) {
		t.Errorf("profile lacks %s", want)
	}
}

func TestSBPLNoUnixSocketDirByDefault(t *testing.T) {
	g := baseGrants()
	g.UnixSocketDirs = nil
	p := GenerateSBPL(g)
	if strings.Contains(p, "(allow network-outbound (subpath") {
		t.Error("no unix dir grant: must not emit any subpath network-outbound rule")
	}
}

func TestSBPLOpenPortZeroWildcard(t *testing.T) {
	g := baseGrants()
	g.OpenPorts = []int{0}
	p := GenerateSBPL(g)
	if !strings.Contains(p, `(allow network-outbound (remote tcp "localhost:*"))`) {
		t.Error("open_port 0 sentinel must emit the localhost:* wildcard rule")
	}
	if strings.Contains(p, `localhost:0`) {
		t.Error("open_port 0 must not emit the invalid localhost:0 literal")
	}
	// The blanket bind/inbound rules still apply with an open port present.
	if !strings.Contains(p, "(allow network-bind)") || !strings.Contains(p, "(allow network-inbound)") {
		t.Error("open_port 0 must keep blanket bind/inbound rules")
	}
	if strings.Contains(p, `remote tcp "*:*"`) {
		t.Error("open_port 0 must not allow outbound to any host (remote tcp \"*:*\")")
	}
}

// open_port 0 must never widen into non-loopback egress: no (local ip ...)
// outbound (it matches every unbound socket) and no "*:*" allow.
func TestSBPLOpenPortZeroNoEgressHole(t *testing.T) {
	g := baseGrants()
	g.OpenPorts = []int{0}
	p := GenerateSBPL(g)
	for _, forbidden := range []string{
		`(allow network-outbound (local ip "*:*"))`,
		`(allow network-outbound (local ip "localhost:*"))`,
		`(allow network-outbound (local tcp "localhost:*"))`,
		`(allow network-outbound (remote tcp "*:*"))`,
		`(allow network-outbound (remote ip "*:*"))`,
	} {
		if strings.Contains(p, forbidden) {
			t.Errorf("open_port 0 emitted an egress-opening rule: %q", forbidden)
		}
	}
	if !strings.Contains(p, `(allow network-outbound (remote tcp "localhost:*"))`) {
		t.Error("open_port 0 must keep the remote-scoped localhost:* allow")
	}
}

func TestSBPLOpenPortZeroMixed(t *testing.T) {
	g := baseGrants()
	g.OpenPorts = []int{4097, 0}
	p := GenerateSBPL(g)
	for _, want := range []string{
		`(allow network-outbound (remote tcp "localhost:4097"))`,
		`(allow network-outbound (remote tcp "localhost:*"))`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("profile missing %q", want)
		}
	}
	if strings.Contains(p, `localhost:0`) {
		t.Error("mixed open_port set must not emit the invalid localhost:0 literal")
	}
}

func TestSBPLOpenPortNonZeroNoWildcard(t *testing.T) {
	g := baseGrants()
	g.OpenPorts = []int{4097}
	p := GenerateSBPL(g)
	if !strings.Contains(p, `(allow network-outbound (remote tcp "localhost:4097"))`) {
		t.Error("non-zero open_port must emit its per-port rule")
	}
	if strings.Contains(p, `(allow network-outbound (remote tcp "localhost:*"))`) {
		t.Error("non-sentinel open_port set must not emit the wildcard rule")
	}
}

func TestSBPLQuoteEscaping(t *testing.T) {
	g := baseGrants()
	g.ReadPaths = []string{`/path/with"quote`}
	p := GenerateSBPL(g)
	if !strings.Contains(p, `(allow file-read* (subpath "/path/with\"quote"))`) {
		t.Error("quotes in paths must be escaped")
	}
}

func TestAncestorDirectoryReadRules(t *testing.T) {
	for _, workdir := range []string{"/work/app", "/Users/u/src/app"} {
		g := baseGrants()
		g.Workdir = workdir
		g.HomeDir = "/Users/u"
		p := GenerateSBPL(g)
		for _, dir := range []string{"/Users/u", filepath.Dir(workdir), filepath.Dir(filepath.Dir(workdir)), "/cfg"} {
			if !strings.Contains(p, "(allow file-read-metadata (literal "+sbplQuote(dir)+"))") {
				t.Errorf("workdir %s: ancestor %s must stay resolvable", workdir, dir)
			}
		}
		if strings.Contains(p, `(subpath "/Users/u")`) {
			t.Errorf("workdir %s: home directory must not receive recursive access", workdir)
		}
		// A data read on a directory lets `ls` list its entry names. Only
		// "/" keeps one, because dyld aborts without it. /dev entries are
		// device files, not directories.
		for _, line := range strings.Split(p, "\n") {
			if (strings.Contains(line, "file-read-data") || strings.Contains(line, "file-read*")) &&
				strings.Contains(line, "(literal ") && !strings.Contains(line, `(literal "/")`) && !strings.Contains(line, `"/dev/`) {
				t.Errorf("workdir %s: directory names must not be listable: %s", workdir, line)
			}
		}
	}
}

func TestGrantsValidate(t *testing.T) {
	g := baseGrants()
	if err := g.Validate(); err != nil {
		t.Errorf("valid grants rejected: %v", err)
	}
	g.NetworkMode = "weird"
	if err := g.Validate(); err == nil {
		t.Error("invalid mode accepted")
	}
	g2 := baseGrants()
	g2.Workdir = ""
	if err := g2.Validate(); err == nil {
		t.Error("empty workdir accepted")
	}
}
