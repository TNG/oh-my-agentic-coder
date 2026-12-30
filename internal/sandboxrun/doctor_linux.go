//go:build linux

package sandboxrun

import (
	"fmt"
	"runtime"

	"github.com/TNG/oh-my-agentic-coder/internal/osinfo"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// DoctorNotes returns extra platform diagnostics for `omac doctor`.
func DoctorNotes() []string {
	if !socketFilterSupported() {
		return unsupportedArchNotes(runtime.GOARCH)
	}
	abi := LandlockABI()
	if abi >= landlockNetABI {
		notes := []string{fmt.Sprintf("[ok] Landlock ABI %d (TCP network rules supported; datagram blocked via seccomp)", abi)}
		// Report the TIOCSTI sysctl as informational: --new-session is the
		// primary fix, but older kernels also lack the sysctl fallback.
		if v, ok := procUint("/proc/sys/dev/tty/legacy_tiocsti"); ok {
			if v == 0 {
				notes = append(notes, "[ok] dev.tty.legacy_tiocsti=0 (TIOCSTI disabled by kernel; --new-session also enforced)")
			} else {
				notes = append(notes, "[warn] dev.tty.legacy_tiocsti=1 (sysctl allows TIOCSTI; --new-session prevents injection)")
			}
		} else {
			notes = append(notes, "[ok] dev.tty.legacy_tiocsti absent (kernel < 6.2 or not configurable; --new-session prevents injection)")
		}
		return notes
	}
	envOnlyActive := false
	if p, _, err := sandboxprofile.Resolve(""); err == nil {
		envOnlyActive = p.Network.EffectiveEnforcement() == sandboxprofile.EnforceEnvOnly
	}
	if envOnlyActive {
		return []string{fmt.Sprintf(
			"[warn] Landlock ABI %d < %d (kernel < 6.7): network.enforcement is already \"env-only\" — advisory filtering active",
			abi, landlockNetABI)}
	}
	return oldKernelNotes(abi, kernelVersionString(), osinfo.Detect())
}

// unsupportedArchNotes is doctor's advice on a processor architecture omac has
// no seccomp socket filter for.
func unsupportedArchNotes(goarch string) []string {
	return []string{
		fmt.Sprintf("[warn] %s: kernel-level network enforcement exists for x86-64 (amd64) and arm64 only;"+
			" omac start will fail with the default profile.", goarch),
		"       Fix: set enforcement to env-only in " + pathutil.SandboxProfileHint("default.json") + ":",
		`         {"network": {"enforcement": "env-only"}}`,
		"       (env-only: filtering via the omac proxy, not the kernel — advisory only)",
	}
}

// oldKernelNotes is doctor's advice for a kernel that cannot enforce the
// network policy. The kernel facts are parameters so the text can be tested
// on any kernel.
func oldKernelNotes(abi int, kernel string, host osinfo.OS) []string {
	return []string{
		fmt.Sprintf(
			"[warn] Landlock ABI %d (%s): network enforcement needs ABI %d (Linux >= 6.7,"+
				" e.g. Ubuntu 24.04 LTS, Fedora 40+); omac start will fail with the default profile.",
			abi, kernel, landlockNetABI),
		landlockFixA(host),
		"       Fix B: set enforcement to env-only in " + pathutil.SandboxProfileHint("default.json") + ":",
		`         {"network": {"enforcement": "env-only"}}`,
		"       (env-only: filtering via the omac proxy, not the kernel — advisory only)",
	}
}

func landlockFixA(host osinfo.OS) string {
	if host == osinfo.WSL {
		return "       Fix A: run `wsl --update` from Windows PowerShell to get a newer WSL kernel (>= 6.7),\n" +
			"       then restart your WSL session."
	}
	return "       Fix A: upgrade to a kernel >= 6.7."
}
