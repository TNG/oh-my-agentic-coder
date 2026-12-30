//go:build linux

package sandboxrun

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// childLeavesSession: bwrap runs with --new-session (see BuildBwrapArgv).
const childLeavesSession = true

// CheckPlatform verifies the Linux sandbox prerequisites: bwrap must
// be installed AND functional (unprivileged user namespaces can be
// disabled by distro policy, in containers, or via sysctl, in which
// case bwrap exists but cannot sandbox anything).
func CheckPlatform() error {
	if _, err := exec.LookPath("bwrap"); err != nil {
		return fmt.Errorf("bubblewrap (bwrap) not found on PATH — install it with your package manager (e.g. apt install bubblewrap / dnf install bubblewrap): %w", err)
	}
	smoke := exec.Command("bwrap", "--ro-bind", "/", "/", "true")
	out, err := smoke.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", usernsDiagnosis(err, firstLine(out)))
	}
	return nil
}

// bwrapRefusesSymlinkDest reports whether this bwrap refuses to mount onto
// a path that is a symlink inside the sandbox, as bwrap >= 0.12 does
// (GHSA-pxhw-h44j-8pfx). It probes the behavior rather than the version
// because distros may backport the fix.
func bwrapRefusesSymlinkDest() bool {
	dir, err := os.MkdirTemp("", "omac-bwrap-probe-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(dir)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(".", link); err != nil {
		return false
	}
	out, _ := exec.Command("bwrap", "--ro-bind", "/", "/", "--tmpfs", link, "true").CombinedOutput()
	return strings.Contains(string(out), "symlink destination")
}

// symlinkDestError explains a launch that bwrap would refuse because of
// symlinks it can't mount onto, and what the user can do about each one.
func symlinkDestError(dests, protected []string) error {
	var b strings.Builder
	b.WriteString("omac can't start the sandbox: this bubblewrap version refuses to mount onto symlinks, and these paths are symlinks:\n")
	for _, d := range dests {
		kind := "granted"
		if slices.Contains(protected, d) {
			kind = "protected"
		}
		fmt.Fprintf(&b, "  %s (%s)\n", d, kind)
	}
	b.WriteString("\n" +
		"For a protected path (omac hides it from the agent), replace the symlink with\n" +
		"the real file or folder, or add the path to filesystem.override_deny in your\n" +
		"sandbox profile if the agent may use it.\n" +
		"For a granted path, grant the folder the symlink points to instead.")
	return errors.New(b.String())
}

// procUint reads a sysctl-style /proc file expected to hold a single
// integer and returns (value, true) on success. Missing files or
// unparseable contents yield (0, false) — the feature is simply absent.
func procUint(path string) (int, bool) {
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		return 0, false
	}
	n, perr := strconv.Atoi(strings.TrimSpace(string(data)))
	if perr != nil {
		return 0, false
	}
	return n, true
}

// usernsDiagnosis turns a failed bwrap smoke test into an actionable
// message, reading the live /proc knobs and AppArmor profile files to pick
// the right cause/fix.
func usernsDiagnosis(runErr error, firstOutLine string) string {
	apparmor, apparmorKnown := procUint("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	clone, cloneKnown := procUint("/proc/sys/kernel/unprivileged_userns_clone")
	return formatUsernsDiagnosis(usernsState{
		runErr:        runErr,
		firstOutLine:  firstOutLine,
		apparmor:      apparmor,
		apparmorKnown: apparmorKnown,
		clone:         clone,
		cloneKnown:    cloneKnown,
		ubuntuProfile: exists(ubuntuBwrapProfile),
		omacProfile:   exists(omacBwrapProfile),
	})
}

// The AppArmor profiles for /usr/bin/bwrap: Ubuntu 26.04 and later ship
// ubuntuBwrapProfile; on 24.04, which ships none, omac asks for
// omacBwrapProfile. With both loaded, AppArmor applies neither.
const (
	ubuntuBwrapProfile = "/etc/apparmor.d/bwrap-userns-restrict"
	omacBwrapProfile   = "/etc/apparmor.d/bwrap"
)

// omacBwrapProfileText and removeOmacBwrapProfileCmd also appear in
// docs/getting-started/quick-start.md; TestQuickStartShowsTheDiagnosisCommands
// keeps the two in step.
const (
	omacBwrapProfileText = "abi <abi/4.0>,\n" +
		"/usr/bin/bwrap flags=(unconfined) {\n" +
		"  userns,\n" +
		"}\n"
	removeOmacBwrapProfileCmd = "sudo apparmor_parser -R " + omacBwrapProfile + " && sudo rm " + omacBwrapProfile
)

// usernsState carries the inputs to the diagnosis so the message
// formatting is pure and unit-testable without touching real /proc.
type usernsState struct {
	runErr        error
	firstOutLine  string
	apparmor      int  // value of apparmor_restrict_unprivileged_userns
	apparmorKnown bool // whether that proc file existed/parsed
	clone         int  // value of unprivileged_userns_clone
	cloneKnown    bool // whether that proc file existed/parsed
	ubuntuProfile bool // ubuntuBwrapProfile exists
	omacProfile   bool // omacBwrapProfile exists
}

func formatUsernsDiagnosis(s usernsState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "bwrap is installed but not functional (unprivileged user namespaces blocked?): %v", s.runErr)
	if s.firstOutLine != "" {
		fmt.Fprintf(&b, " — %s", s.firstOutLine)
	}

	switch {
	// Typically Ubuntu 24.04 upgraded to 26.04 with omac's profile still in
	// place.
	case s.apparmorKnown && s.apparmor == 1 && s.ubuntuProfile && s.omacProfile:
		b.WriteString(
			"\n\nCause: two AppArmor profiles claim /usr/bin/bwrap, so AppArmor applies neither\n" +
				"and bwrap is denied the user namespace it needs:\n" +
				"    " + ubuntuBwrapProfile + " (shipped with Ubuntu 26.04 and later)\n" +
				"    " + omacBwrapProfile + " (the one omac asks for on Ubuntu 24.04)\n" +
				"Fix: remove " + omacBwrapProfile + "; Ubuntu's profile then applies on its own:\n" +
				"    " + removeOmacBwrapProfileCmd)

	// Ubuntu 23.10+/24.04: AppArmor restricts unprivileged userns for
	// any unconfined binary (bwrap has no shipped profile) unless its
	// profile carries `userns create`. Enabled by default on 24.04.
	case s.apparmorKnown && s.apparmor == 1 && !s.ubuntuProfile:
		b.WriteString(
			"\n\nCause: AppArmor is restricting unprivileged user namespaces " +
				"(kernel.apparmor_restrict_unprivileged_userns=1), the default on Ubuntu 24.04+.\n" +
				"bwrap has no AppArmor profile, so it is denied the user namespace it needs.\n" +
				"Fix A (preferred — keeps the protection for every other program): grant just bwrap\n" +
				"the permission. Create " + omacBwrapProfile + " with:\n" +
				indentLines(omacBwrapProfileText, "    ") +
				"then load it:\n" +
				"    sudo apparmor_parser -r " + omacBwrapProfile + "\n" +
				"Fix B (system-wide, weaker — reverts to pre-23.10 behaviour):\n" +
				"    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0\n" +
				"  make it persist across reboots:\n" +
				"    echo 'kernel.apparmor_restrict_unprivileged_userns=0' | sudo tee /etc/sysctl.d/60-apparmor-namespace.conf")

	// Distro kernels with the all-or-nothing switch (Debian/older
	// Ubuntu/Arch): unprivileged userns disabled entirely.
	case s.cloneKnown && s.clone == 0:
		b.WriteString(
			"\n\nCause: unprivileged user namespaces are disabled system-wide " +
				"(kernel.unprivileged_userns_clone=0).\n" +
				"Fix: sudo sysctl -w kernel.unprivileged_userns_clone=1\n" +
				"  persist: echo 'kernel.unprivileged_userns_clone=1' | sudo tee /etc/sysctl.d/60-userns.conf")

	// No recognised knob: likely a container without userns, a hardening
	// sysctl, or seccomp policy. Keep the generic hint.
	default:
		b.WriteString(
			"\n\nThis usually means unprivileged user namespaces are unavailable here " +
				"(restricted by AppArmor/sysctl, or running in a container that disallows them).\n" +
				"On Ubuntu 24.04+ check: cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	}
	return b.String()
}

// kernelVersionString returns the running kernel version string from
// /proc/version (e.g. "6.1.0-28-amd64"). Returns "unknown" on failure.
func kernelVersionString() string {
	data, err := os.ReadFile("/proc/version")
	if err != nil {
		return "unknown"
	}
	// Format: "Linux version 6.19.11-200.fc43.x86_64 (builder@...) ..."
	fields := strings.Fields(string(data))
	if len(fields) >= 3 {
		return fields[2]
	}
	return strings.TrimSpace(string(data))
}

// resolveInnerBinaryDirs, resolveInnerBinaryPath, shebangInterpreter,
// and resolveInterpreterDirs live in resolve_binary.go (platform-neutral).

func indentLines(text, prefix string) string {
	return prefix + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n"+prefix) + "\n"
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// BuildChildArgv wraps the inner command in bwrap + the stage2
// re-exec. self is the path to the running omac binary.
func BuildChildArgv(g *Grants, innerArgv []string) ([]string, error) {
	if err := CheckPlatform(); err != nil {
		return nil, err
	}
	// Both filtered (kernel enforcement) and blocked mode apply a
	// Landlock TCP ruleset and the seccomp socket filter in stage2; gate
	// on both up front so the failure is a clear pre-launch error, not a
	// stage2 crash.
	needsLandlock := (g.NetworkMode == sandboxprofile.ModeFiltered && g.Enforcement == sandboxprofile.EnforceKernel) ||
		g.NetworkMode == sandboxprofile.ModeBlocked
	if needsLandlock && !socketFilterSupported() {
		return nil, unsupportedArchRefusal(runtime.GOARCH)
	}
	if needsLandlock && !LandlockNetSupported() {
		return nil, oldKernelRefusal(kernelVersionString(), LandlockABI())
	}
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve omac executable: %w", err)
	}
	// Resolve symlinks so the bind target is the real file (a symlink
	// bind would dangle if its target dir is not in the namespace).
	if resolved, rerr := filepath.EvalSymlinks(self); rerr == nil {
		self = resolved
	}
	// The omac binary itself must exist inside the mount namespace for
	// bwrap to exec stage2. It commonly lives outside the granted
	// trees (~/go/bin, ~/.local/bin, /opt/omac, ...), so grant it
	// read-only explicitly. If a baseline grant already covers it, the
	// redundant bind is harmless (bwrap re-binding under a parent bind is
	// idempotent; BuildBwrapArgv's dedupe drops only exact-duplicate paths).
	gz := *g
	gz.ReadPaths = append(append([]string{}, g.ReadPaths...), self)

	// The inner harness binary (e.g. opencode / claude) must also be
	// reachable inside the namespace. Harnesses are frequently installed
	// outside the baseline trees — version managers like mise, asdf, nvm,
	// or volta put them under ~/.local/share/<mgr>/installs/..., and bun
	// installs a ~/.bun/bin shim pointing into ~/.bun/install/... — so a
	// plain ~/.local/bin grant is not enough. Resolve the binary on the
	// host PATH (the same lookup `which opencode` performs) and grant both
	// the PATH-entry (shim) directory and the symlink-resolved real
	// directory read-only, so the shim is found on PATH and its target plus
	// sibling files (shared libs, node runtime) are reachable too. Redundant
	// grants are harmless (bwrap re-binding under a parent bind is idempotent;
	// BuildBwrapArgv's dedupe drops only exact-duplicate paths, not overlaps).
	gz.ReadPaths = append(gz.ReadPaths, resolveInnerBinaryDirs(innerArgv)...)
	if err := gz.validateDataAccess(); err != nil {
		return nil, err
	}

	// Rewrite argv[0] to the symlink-resolved real path so stage2 execs
	// the real binary directly instead of following a symlink chain inside
	// the sandbox. This avoids granting read access to intermediate
	// directories in the chain (e.g. ~/.codex/packages/standalone/current/
	// when ~/.local/bin/codex -> ~/.codex/.../current/bin/codex ->
	// ~/.codex/.../releases/.../bin/codex). Only the binary's final
	// directory is granted (via resolveInnerBinaryDirs above).
	resolvedArgv := make([]string, len(innerArgv))
	copy(resolvedArgv, innerArgv)
	if p := resolveInnerBinaryPath(innerArgv); p != "" {
		resolvedArgv[0] = p
	}

	stage2 := []string{self, "sandbox", "stage2"}
	stage2 = append(stage2, Stage2Args(&gz)...)
	stage2 = append(stage2, "--")
	stage2 = append(stage2, resolvedArgv...)
	argv, err := BuildBwrapArgv(&gz, stage2)
	if err != nil {
		return nil, err
	}
	// bwrap's own error for these names the path but not the cause or fix.
	if dests := symlinkMountDests(argv); len(dests) > 0 && bwrapRefusesSymlinkDest() {
		return nil, symlinkDestError(dests, gz.ProtectedPaths)
	}
	return argv, nil
}

// unsupportedArchRefusal is the launch error on a processor architecture omac
// has no seccomp socket filter for.
func unsupportedArchRefusal(goarch string) error {
	//lint:ignore ST1005 multi-paragraph user-facing message, punctuation is intentional
	return fmt.Errorf(
		"omac can't enforce network filtering on %s processors, so it won't start.\n"+
			"\n"+
			"The kernel-level network block of omac exists for x86-64 (amd64) and\n"+
			"arm64 only.\n"+
			"\n"+
			"With network.mode \"filtered\" you can switch to \"env-only\" mode (advisory\n"+
			"filtering): omac still runs its proxy and sets HTTP_PROXY/HTTPS_PROXY\n"+
			"inside the sandbox, but nothing at the kernel level stops a program that\n"+
			"ignores them. To use it, set network.enforcement to \"env-only\" in your\n"+
			"sandbox profile at %s, e.g.:\n"+
			"    {\"network\": {\"enforcement\": \"env-only\"}}\n"+
			"then re-run your command.",
		goarch, pathutil.SandboxProfileHint("default.json"))
}

// oldKernelRefusal is the launch error for a kernel that cannot enforce the
// network policy. The kernel facts are parameters so the text can be tested
// on any kernel.
func oldKernelRefusal(kernel string, abi int) error {
	//lint:ignore ST1005 multi-paragraph user-facing message, punctuation is intentional
	return fmt.Errorf(
		"omac can't enforce network filtering on this kernel, so it won't start.\n"+
			"\n"+
			"To control the agent's internet access, omac runs a small\n"+
			"HTTP/HTTPS proxy on your machine and normally uses a Linux kernel feature\n"+
			"(Landlock ABI 4, needs Linux 6.7+) to route the agent's TCP traffic\n"+
			"through that proxy. This kernel is %s (ABI %d), which is too old for it.\n"+
			"\n"+
			"You have two options:\n"+
			"\n"+
			"Fix A: upgrade to a kernel >= 6.7 (e.g. Ubuntu 24.04 LTS, Fedora 40+) to\n"+
			"  keep full, kernel-enforced filtering. (On WSL, whether a newer kernel is\n"+
			"  available depends on your setup. Try `wsl --update` from Windows.\n"+
			"  You can also try a different distribution.)\n"+
			"\n"+
			"Fix B: switch to \"env-only\" mode (advisory filtering). omac still runs the\n"+
			"  proxy and sets the standard HTTP_PROXY/HTTPS_PROXY environment variables\n"+
			"  inside the sandbox. Programs that read those variables (curl, most HTTP\n"+
			"  libraries, many package managers) keep going through the proxy and stay\n"+
			"  filtered. But those variables are just a convention: the agent (or any\n"+
			"  program it runs) can ignore them and open a direct network connection,\n"+
			"  and nothing at the kernel level stops it. So filtering becomes advisory,\n"+
			"  not enforced. To use it, set network.enforcement to \"env-only\" in your\n"+
			"  sandbox profile at %s (create\n"+
			"  the file if it does not exist), e.g.:\n"+
			"      {\"network\": {\"enforcement\": \"env-only\"}}\n"+
			"  then re-run your command.",
		kernel, abi, pathutil.SandboxProfileHint("default.json"))
}
