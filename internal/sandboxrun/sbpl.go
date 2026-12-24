package sandboxrun

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// sbplKeychainNameRegex matches keychain files by name anywhere, in any
// letter case: login.keychain-db, ci.keychain, X.KEYCHAIN.
const sbplKeychainNameRegex = `\.[kK][eE][yY][cC][hH][aA][iI][nN](-[dD][bB])?$`

// GenerateSBPL renders the Seatbelt profile for the grant set. Pure
// string generation — unit-testable on every platform; only the exec
// path is darwin-specific.
//
// Seatbelt is last-match-wins, so the denies come after every allow:
// allows (files, devices, network) -> keychain name-deny -> read-only
// root-store re-allow -> secret-name denies (.env, ...) -> protected-path
// denies. The root-store re-allow is the one allow that follows a deny. It
// undoes only the keychain name-deny before it: the secret-name and
// protected-path denies come later, so a user's deny that covers the root
// store wins.
func GenerateSBPL(g *Grants) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n\n")

	// Process lifecycle. Exec/fork are required for any shell-out;
	// process-info and signals are scoped to the sandbox itself.
	b.WriteString("(allow process-exec*)\n")
	b.WriteString("(allow process-fork)\n")
	b.WriteString("(allow process-info* (target self))\n")
	b.WriteString("(allow process-info* (target same-sandbox))\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow signal (target same-sandbox))\n\n")

	// Mach: allow lookups generally but wall off the Keychain daemons
	// (`security` and friends fail cleanly) and com.apple.bsd.dirhelper,
	// which creates a missing per-user temp or cache directory outside the
	// sandbox on the caller's behalf.
	//
	// com.apple.SecurityServer (securityd) stays reachable: Security.framework
	// needs it to read Apple's root certificates, so TLS clients built on
	// Secure Transport (e.g. Rust native-tls in Copilot CLI >= 1.0.93) fail
	// with "bad certificate format" without it (#340). Keychain items stay
	// unreadable: the legacy keychain API opens the keychain files in-process,
	// and keychain files are denied by folder and by name (see below).
	b.WriteString("(allow mach-lookup)\n")

	// seatbelt.headless_browser: the rules a headless Chromium-family
	// browser needs (see docs/configuration.md). They precede every deny
	// omac writes (last-match-wins), so they cannot reopen the keychain,
	// secret or protected-path denials below; omac's own allows come
	// later, so they cannot narrow an existing grant either.
	if g.SeatbeltHeadlessBrowser {
		b.WriteString("(allow iokit-open)\n")
		b.WriteString(`(allow mach-register (global-name-regex #"^(org\.chromium\.|com\.google\.chrome\.)"))` + "\n")
		b.WriteString(`(allow file-read-metadata (regex #"^/Users/[^/]+/Library$"))` + "\n")
		b.WriteString(`(allow file-read-metadata (regex #"^/Users/[^/]+/Library/Caches$"))` + "\n\n")
	}
	for _, svc := range []string{
		"com.apple.securityd",
		"com.apple.security.keychaind",
		"com.apple.secd",
		"com.apple.security.agent",
		"com.apple.bsd.dirhelper",
	} {
		fmt.Fprintf(&b, "(deny mach-lookup (global-name %s))\n", sbplQuote(svc))
	}
	b.WriteString("\n")

	// Misc system facilities required by real-world toolchains.
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow ipc-posix-shm)\n")
	b.WriteString("(allow system-socket)\n\n")

	// dyld reads "/" at startup; with metadata only every process aborts.
	// Literal only, not subpath. So `ls /` stays possible.
	b.WriteString("(allow file-read* (literal \"/\"))\n")

	// --- Read allows ---
	readable := append(append([]string{}, g.ReadPaths...), g.AllowPaths...)
	for _, p := range readable {
		for _, fp := range g.ruleForms(p) {
			fmt.Fprintf(&b, "(allow file-read* (subpath %s))\n", sbplQuote(fp))
		}
	}
	for _, file := range g.ReadFiles {
		for _, fp := range fileForms(file) {
			fmt.Fprintf(&b, "(allow file-read* (literal %s))\n", sbplQuote(fp))
		}
	}
	// Metadata, not data, on every directory above the working directory
	// and the grants, and on HOME (OpenCode v2 resolves it even when no
	// grant lies below it): a data read would let `ls` list entry names.
	// getcwd works inside the working directory, but not from HOME or
	// above it, where only the shell builtin `pwd` works.
	ancestorRoots := append(append(append([]string{g.Workdir}, g.ReadPaths...), g.WritePaths...), g.AllowPaths...)
	resolvable := ancestorDirs(ancestorRoots)
	if g.HomeDir != "" {
		for _, p := range pathForms(g.HomeDir) {
			if !slices.Contains(resolvable, p) {
				resolvable = append(resolvable, p)
			}
		}
	}
	for _, p := range resolvable {
		fmt.Fprintf(&b, "(allow file-read-metadata (literal %s))\n", sbplQuote(p))
	}
	// DYLD-injection defense: only readable paths may be mapped
	// executable. (allow file-read* implies open; mapping is separate.)
	for _, p := range readable {
		for _, fp := range g.ruleForms(p) {
			fmt.Fprintf(&b, "(allow file-map-executable (subpath %s))\n", sbplQuote(fp))
		}
	}
	b.WriteString("\n")

	// --- Write allows ---
	writable := append(append([]string{}, g.WritePaths...), g.AllowPaths...)
	for _, p := range writable {
		for _, fp := range g.ruleForms(p) {
			fmt.Fprintf(&b, "(allow file-write* (subpath %s))\n", sbplQuote(fp))
		}
	}
	b.WriteString("\n")

	// --- Devices every process needs ---
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/dtracehelper"} {
		fmt.Fprintf(&b, "(allow file-read* file-write-data (literal %s))\n", sbplQuote(dev))
	}
	b.WriteString("(allow file-read* file-write-data (regex #\"^/dev/tty\"))\n")
	b.WriteString("(allow file-ioctl (regex #\"^/dev/tty\") (literal \"/dev/ptmx\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\"))\n")
	b.WriteString("(allow pseudo-tty)\n\n")

	// --- Network ---
	b.WriteString(generateSBPLNetwork(g))
	b.WriteString("\n")

	// --- Denies (last, so no allow can reopen them) ---
	// securityd is reachable (see the mach section), so it decrypts any
	// unlocked keychain whose file the process can read. Keychains outside
	// the protected folders (e.g. a CI signing keychain in /tmp) must be
	// hidden by name. Apple's read-only root stores stay readable: TLS
	// trust evaluation needs them. The re-allow must stay directly after
	// the name-deny: moved before it, the deny would hide the root store
	// and break TLS again.
	sbplDenyAll(&b, fmt.Sprintf("(regex #\"%s\")", sbplKeychainNameRegex))
	b.WriteString("(allow file-read* (subpath \"/System/Library/Keychains\"))\n")

	b.WriteString(sbplNameDenies(g))
	for _, p := range g.ProtectedPaths {
		for _, fp := range pathForms(p) {
			sbplDenyAll(&b, "(subpath "+sbplQuote(fp)+")")
		}
	}
	// The data folder's contents are the agent's, its entry is not: removed
	// and replaced by a link, it would point another launch of this workdir
	// at another workdir's data.
	for _, fp := range g.dataForms {
		fmt.Fprintf(&b, "(deny file-write-unlink file-write-create (literal %s))\n", sbplQuote(fp))
	}
	return b.String()
}

// sbplDeniedOps are the operations a protected path is closed to: those the
// profile allows somewhere that a path filter can restrict. network-outbound
// is among them because Seatbelt files a Unix-socket connect under it, not
// under file access.
var sbplDeniedOps = []string{"file-read*", "file-write*", "file-ioctl", "file-map-executable", "process-exec*", "network-outbound"}

// sbplDenyAll closes whatever filter matches to every operation in
// sbplDeniedOps.
func sbplDenyAll(b *strings.Builder, filter string) {
	for _, op := range sbplDeniedOps {
		fmt.Fprintf(b, "(deny %s %s)\n", op, filter)
	}
}

// generateSBPLNetwork emits the network section per NetworkMode.
func generateSBPLNetwork(g *Grants) string {
	var b strings.Builder
	// env-only enforcement (filtered mode) mirrors the Linux escape hatch:
	// stage2 execs with no --enforce, so the kernel imposes no network
	// restriction and filtering rides on the injected HTTP(S)_PROXY env
	// alone. Emitting (deny network*) here would — unlike Linux — still
	// block raw sockets the proxy env can't cover (e.g. the Gradle daemon's
	// random loopback port), so relax to (allow network*) instead.
	if g.NetworkMode == sandboxprofile.ModeFiltered && g.Enforcement == sandboxprofile.EnforceEnvOnly {
		b.WriteString("(allow network*)\n")
		return b.String()
	}
	switch g.NetworkMode {
	case sandboxprofile.ModeOpen:
		b.WriteString("(allow network*)\n")
		return b.String()
	case sandboxprofile.ModeBlocked:
		b.WriteString("(deny network*)\n")
	default: // filtered
		b.WriteString("(deny network*)\n")
		if g.ProxyPort > 0 {
			fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", g.ProxyPort)
		}
		for _, p := range g.AllowTCPConnect {
			fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"*:%d\"))\n", p)
		}
		// 0 is the "any loopback port" sentinel: for tools that connect
		// back over a random ephemeral port they can't predeclare.
		wildcardLoopback := false
		for _, p := range g.OpenPorts {
			if p == 0 {
				wildcardLoopback = true
				continue
			}
			fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", p)
		}
		if wildcardLoopback {
			b.WriteString("(allow network-outbound (remote tcp \"localhost:*\"))\n")
		}
		// Seatbelt cannot filter bind by port: any listen/open port
		// grants bind+inbound generally (documented platform limit).
		if len(g.ListenPorts) > 0 || len(g.OpenPorts) > 0 {
			b.WriteString("(allow network-bind)\n")
			b.WriteString("(allow network-inbound)\n")
		}
	}
	// AF_UNIX: Seatbelt classifies unix-socket connect as network-outbound.
	// Grant the bridge socket explicitly.
	for _, sock := range g.UnixSockets {
		for _, fp := range pathForms(sock) {
			fmt.Fprintf(&b, "(allow network-outbound (literal %s))\n", sbplQuote(fp))
		}
	}
	// AF_UNIX dirs: connect to any socket under the dir (subpath), for
	// daemons with dynamic socket names. Path-scoped, so it can't reach
	// other host sockets; a path filter matches only AF_UNIX, no TCP egress.
	for _, dir := range g.UnixSocketDirs {
		for _, fp := range pathForms(dir) {
			fmt.Fprintf(&b, "(allow network-outbound (subpath %s))\n", sbplQuote(fp))
		}
	}
	// mDNSResponder carve-out so DNS keeps working under deny network*.
	fmt.Fprintf(&b, "(allow network-outbound (literal %s))\n", sbplQuote("/private/var/run/mDNSResponder"))
	return b.String()
}

// ruleForms returns the spellings a rule for grant p names.
func (g *Grants) ruleForms(p string) []string {
	if p == g.DataDir && len(g.dataForms) > 0 {
		return g.dataForms
	}
	return pathForms(p)
}

// pathForms returns the literal path plus its canonicalized form when
// they differ (/tmp vs /private/tmp). When the path doesn't exist yet
// (e.g. an --allow-unix-dir whose daemon mints it after launch),
// EvalSymlinks can't resolve it, so we canonicalize the deepest existing
// ancestor and re-graft the tail — otherwise a /tmp rule never matches
// the kernel's /private/tmp path.
func pathForms(p string) []string {
	out := []string{p}
	if resolved := canonicalPath(p); resolved != "" && resolved != p {
		out = append(out, resolved)
	}
	return out
}

// fileForms is pathForms for a single file in a folder that other programs
// write to. It resolves the folder and keeps the file's own name: a symlink
// someone put in the file's place would otherwise add a rule for its target.
func fileForms(file string) []string {
	out := []string{file}
	if dir := canonicalPath(filepath.Dir(file)); dir != "" {
		if resolved := filepath.Join(dir, filepath.Base(file)); resolved != file {
			out = append(out, resolved)
		}
	}
	return out
}

func canonicalPath(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	dir, tail := filepath.Dir(p), filepath.Base(p)
	for dir != "/" && dir != "." {
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(resolved, tail)
		}
		dir, tail = filepath.Dir(dir), filepath.Join(filepath.Base(dir), tail)
	}
	return ""
}

// ancestorDirs returns every distinct ancestor directory of the given
// paths, including "/".
func ancestorDirs(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		for _, form := range pathForms(p) {
			dir := filepath.Dir(form)
			for dir != "/" && dir != "." {
				if seen[dir] {
					break
				}
				seen[dir] = true
				out = append(out, dir)
				dir = filepath.Dir(dir)
			}
		}
	}
	if !seen["/"] {
		out = append(out, "/")
	}
	return out
}

// sbplQuote renders a Scheme string literal.
func sbplQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// sbplNameDenies hides secret files by name in the folders too large for
// the launch-time scan (Grants.NameDenyRoots): below each such folder,
// every file or folder whose name matches one of NameDenyGlobs. Unlike
// the scan, this also covers files created during the session. It is
// stricter than the scan in one way: it also matches inside dependency
// and cache folders the scan skips (node_modules, ...).
// resolveDenyPaths only puts a folder here if canDenyByName accepted it,
// so sbplNameRegex cannot fail for it.
func sbplNameDenies(g *Grants) string {
	var b strings.Builder
	for _, root := range g.NameDenyRoots {
		for _, fp := range pathForms(root) {
			res, err := sbplNameRegex(fp, g.NameDenyGlobs)
			if err != nil {
				continue
			}
			for _, re := range res {
				sbplDenyAll(&b, "(regex #\""+re+"\")")
			}
		}
	}
	return b.String()
}

// sbplNameRegex returns one regular expression per glob that matches a
// path below root whose name, or the name of a folder on the way below
// root, matches the glob. For root /p and glob .env it matches /p/.env,
// /p/a/b/.env, /p/a/.env/x and /p/.ENV (letters match either case, as
// the disk does by default), but not /p/.env.example, /p/x.env or
// /q/.env. Globs use filepath.Match syntax; only * and ? are supported,
// and a path or glob the rule cannot spell (a quote, a control
// character or backslash, [ in a glob) is an error.
func sbplNameRegex(root string, globs []string) ([]string, error) {
	if strings.ContainsAny(root, "\"\\\x00\n\r") {
		return nil, fmt.Errorf("folder path %q cannot be used in a name rule", root)
	}
	prefix := "^" + regexQuote(strings.TrimSuffix(root, "/")) + "/(.*/)?"
	var out []string
	for _, g := range globs {
		if g == "" || strings.ContainsAny(g, "[\\/\"\x00\n\r") {
			return nil, fmt.Errorf("pattern %q cannot be used in a name rule", g)
		}
		var name strings.Builder
		for _, r := range g {
			switch r {
			case '*':
				name.WriteString("[^/]*")
			case '?':
				name.WriteString("[^/]")
			default:
				// macOS disks ignore case by default: .ENV opens .env.
				if lo, up := unicode.ToLower(r), unicode.ToUpper(r); lo != up {
					name.WriteString("[" + string(lo) + string(up) + "]")
				} else {
					name.WriteString(regexQuote(string(r)))
				}
			}
		}
		out = append(out, prefix+name.String()+"(/.*)?$")
	}
	return out, nil
}

// regexQuote escapes the characters that have a meaning in a regular
// expression.
func regexQuote(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\.+*?()|[]{}^$`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
