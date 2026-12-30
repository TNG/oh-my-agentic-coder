package sandboxprofile

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
)

// Baseline is the implicit platform grant/deny set merged into every
// resolved profile. Paths here are pre-expansion (may use ~
// and $VAR) and are filtered for existence at launch time.
type Baseline struct {
	// Read: read-only system paths required for process execution.
	Read []string
	// Write: device paths that must stay writable. Never a temp tree: a
	// session gets its temp space as an explicit per-launch grant.
	Write []string
	// ProtectedPaths are denied even when covered by a broader grant,
	// unless listed in filesystem.override_deny.
	ProtectedPaths []string
	// WorkdirProtected are basenames (e.g. ".env") denied inside the
	// workdir and any explicitly granted tree. Unlike ProtectedPaths,
	// they are resolved at launch time against the actual workdir, so
	// they catch workdir-relative files the static ProtectedPaths set
	// cannot.
	WorkdirProtected []string
	// CreatedToHide are protected folders that omac creates at launch when
	// they are missing and a grant covers them. The Linux sandbox hides a
	// protected folder by mounting over it, which needs the folder to exist.
	// omac does not create paths just to block them; an entry here is the
	// exception for a folder where another program may later place something
	// that the session must never reach: a way to run code outside the
	// sandbox, or the data of other workdirs.
	CreatedToHide []HiddenDir
}

// HiddenDir is a protected folder that omac creates so that it can be hidden.
type HiddenDir struct {
	Path string
	// Risk ends the warning that omac prints when it cannot create the
	// folder: what a session gains if the folder appears later.
	Risk string
}

// PlatformBaseline returns the baseline for the current GOOS.
func PlatformBaseline() Baseline {
	if runtime.GOOS == "darwin" {
		return darwinBaseline()
	}
	return linuxBaseline()
}

// TempTrees returns the folders that all programs of the user, or of the
// machine, keep temporary and cached files in. macOS reaches /tmp and /var
// through links to /private, so both spellings are listed.
func TempTrees() []string {
	return []string{
		"/tmp", "/private/tmp",
		"/var/tmp", "/private/var/tmp",
		"/var/folders", "/private/var/folders",
	}
}

// dataDirEntries are the folders that hold the application data of every
// workdir (chats, logins). Both spellings are covered like the config pair. A
// launch in the workdir data scope lifts them to reach its own folder below.
var dataDirEntries = []string{"~/.local/share/omac", "$XDG_DATA_HOME/omac"}

// ProtectedDataDirs returns the expanded dataDirEntries that overrideDeny does
// not lift.
func ProtectedDataDirs(overrideDeny []string) []string {
	return EffectiveProtectedPaths(Baseline{ProtectedPaths: dataDirEntries}, overrideDeny)
}

// dataHomeOmacDir is the protected entry for <data home>/omac that names the
// data home omac uses: $XDG_DATA_HOME when set, else ~/.local/share.
func dataHomeOmacDir() string {
	if os.Getenv("XDG_DATA_HOME") != "" {
		return "$XDG_DATA_HOME/omac"
	}
	return "~/.local/share/omac"
}

// SharedOpenCodePTYDir is the folder where every OpenCode process of the
// current user puts the socket of its shell helper. Both baselines protect
// it: those helpers run outside the sandbox and run commands for any client
// holding a token the session can read.
func SharedOpenCodePTYDir() string {
	return fmt.Sprintf("/tmp/opencode-pty-%d", os.Getuid())
}

// protectedCommon is the cross-platform protected-path set
// (credentials, shell history, shell configs).
func protectedCommon() []string {
	return append([]string{
		// omac config dir: holds approvals.json and sandbox profiles;
		// reachable from inside the sandbox → forged skill approvals.
		// Both spellings covered: ~/.config is the conventional default;
		// $XDG_CONFIG_HOME overrides it on systems that set it.
		"~/.config/omac",
		"$XDG_CONFIG_HOME/omac",
		// omac state dir: holds the sandbox log everywhere and the
		// audit trail wherever this spelling is its default (the
		// XDG_STATE_HOME redirect, and the non-macOS default) — the
		// evidence of what a session did. Reachable from inside the
		// sandbox, a session could read the shared trail (process
		// launches, network decisions, secret injections) and truncate
		// or delete it. Both spellings covered like the config pair;
		// macOS without the redirect defaults the trail to
		// ~/Library/Logs/omac, protected in the darwin list below.
		"~/.local/state/omac",
		"$XDG_STATE_HOME/omac",
		// credentials
		"~/.ssh",
		"~/.gnupg",
		"~/.aws",
		"~/.azure",
		"~/.config/gcloud",
		"~/.gcloud",
		"~/.kube",
		"~/.docker",
		"~/.git-credentials",
		"~/.netrc",
		"~/.npmrc",
		"~/.vault-token",
		"~/.credentials",
		"~/.secrets",
		"~/.keys",
		"~/.pki",
		"~/.terraform.d",
		"~/.config/op",
		// shell history
		"~/.bash_history",
		"~/.zsh_history",
		"~/.history",
		"~/.python_history",
		// shell configs (may embed secrets)
		"~/.zshrc",
		"~/.zprofile",
		"~/.zshenv",
		"~/.zlogin",
		"~/.zlogout",
		"~/.bashrc",
		"~/.bash_profile",
		"~/.bash_login",
		"~/.bash_logout",
		"~/.profile",
		"~/.config/fish",
		"~/.env",
		"~/.envrc",
	}, slices.Concat(dataDirEntries, openCodeDesktopDirs())...)
}

// openCodeDesktopDirs are OpenCode Desktop's data dirs, every channel, in
// every layout internal/opencodestate looks in: ai.opencode.desktop* up to
// Desktop 2.5, rune-opencode* from 2.6. They hold the passwords of the
// servers the Desktop lists, including those omac serve
// --for-opencode-desktop adds, and omac's Desktop plugin. Both platforms'
// layouts are listed because the drift test in opencodestate compares
// against one list.
func openCodeDesktopDirs() []string {
	var out []string
	for _, id := range []string{"ai.opencode.desktop", "ai.opencode.desktop.beta"} {
		out = append(out,
			"~/Library/Application Support/"+id,
			"$XDG_CONFIG_HOME/"+id,
			"~/.config/"+id,
			"$XDG_DATA_HOME/"+id,
			"~/.local/share/"+id,
		)
	}
	for _, id := range []string{"rune-opencode", "rune-opencode.stable", "rune-opencode.beta"} {
		out = append(out,
			"~/Library/Application Support/"+id,
			"$XDG_DATA_HOME/"+id,
			"~/.local/share/"+id,
			"$XDG_CONFIG_HOME/"+id,
			"~/.config/"+id,
		)
	}
	return out
}

// workdirProtectedCommon are basenames denied inside the workdir and
// any explicitly granted tree. Resolved at launch time against the
// actual workdir (see ResolveGrants), so workdir-relative files like
// `<workdir>/.env` are blocked by default without a --deny flag.
func workdirProtectedCommon() []string {
	return []string{
		".env",
		".envrc",
		".env.local",
		".env.development",
		".env.production",
		".env.staging",
		".env.test",
		".env.development.local",
		".env.production.local",
		".env.test.local",
		".env.backup",
		// The human's IDE reads these and runs tasks from them when the
		// project is opened, so they are the workdir counterpart of the
		// .git/hooks carve-out (#589).
		".idea",
		".vscode",
	}
}

func darwinBaseline() Baseline {
	return Baseline{
		Read: []string{
			"/bin", "/sbin", "/usr/bin", "/usr/sbin",
			"/usr/local/bin", "/usr/lib", "/usr/local/lib", "/usr/share",
			"/System", "/Library",
			"/dev",
			"/private/var/db/dyld", "/var/db",
			"/private/var/select", "/var/select",
			"/etc", "/private/etc",
			"/usr/share/zoneinfo", "/usr/share/terminfo",
			"/var/db/timezone",
			"/opt", "/Applications",
			// Homebrew
			"/opt/homebrew", "/usr/local/Cellar", "/usr/local/opt",
			// user tools
			"~/.local/bin",
		},
		Write: []string{
			"/dev",
		},
		ProtectedPaths: append(protectedCommon(),
			// container sockets: root-equivalent host access if reachable
			"/var/run/docker.sock",
			SharedOpenCodePTYDir(),
			// omac's darwin audit dir: without an XDG_STATE_HOME
			// redirect the audit trail defaults to
			// ~/Library/Logs/omac/audit while the sandbox log stays
			// in the state dir. The deny closes this path under a
			// broader grant; on macOS a grant over an ancestor
			// (for example ~/Library) can still rename
			// ~/Library/Logs and move the trail out of the deny
			// (see docs/security.md#filesystem).
			"~/Library/Logs/omac",
			// keychains / password stores
			"~/Library/Keychains",
			"/Library/Keychains",
			"~/.password-store",
			"~/.1password",
			"~/Library/Group Containers/2BUA8C4S2C.com.1password",
			"~/Library/Application Support/1Password",
			"~/Library/Containers/com.1password.1password",
			// browser data
			"~/Library/Application Support/Google/Chrome",
			"~/Library/Application Support/Firefox",
			"~/Library/Application Support/Microsoft Edge",
			"~/Library/Application Support/Arc",
			"~/Library/Application Support/Brave Browser",
			"~/Library/Safari",
			// private user data
			"~/Library/Messages",
			"~/Library/Mail",
			"~/Library/Cookies",
			"~/Library/Containers/com.apple.Safari",
			"~/Library/Application Support/MobileSync",
		),
		WorkdirProtected: workdirProtectedCommon(),
	}
}

func linuxBaseline() Baseline {
	return Baseline{
		Read: []string{
			"/bin", "/sbin", "/usr",
			"/lib", "/lib64",
			"/etc",
			"/run/systemd/resolve", // resolv.conf indirection on systemd hosts
			"~/.local/bin",
		},
		Write: []string{},
		ProtectedPaths: append(protectedCommon(),
			// container sockets: root-equivalent host access if reachable.
			// Both entries are listed because /var/run is a symlink to
			// /run on most modern distros but not universally, and
			// ProtectedPaths matching is a literal string prefix check
			// (no symlink resolution).
			"/var/run/docker.sock",
			"/run/docker.sock",
			SharedOpenCodePTYDir(),
			// keyring / password stores
			"~/.password-store",
			"~/.local/share/keyrings",
			"~/.config/keyrings",
			// browser data
			"~/.mozilla",
			"~/.config/google-chrome",
			"~/.config/chromium",
			"~/.config/microsoft-edge",
			"~/.config/BraveSoftware",
		),
		WorkdirProtected: workdirProtectedCommon(),
		CreatedToHide: []HiddenDir{{
			Path: SharedOpenCodePTYDir(),
			Risk: "An OpenCode outside the sandbox keeps its shell helper there; if one starts while this session runs, the agent can use it to run commands outside the sandbox.",
		}, {
			Path: dataHomeOmacDir(),
			Risk: "omac keeps the data of every workdir there; if a launch in another workdir creates it while this session runs, the agent can read the chats and provider logins of the workdirs that keep their data apart.",
		}},
	}
}

// EffectiveProtectedPaths returns the platform protected set minus the
// profile's override_deny holes. Comparison happens on the expanded
// form of both lists; entries whose variables expand to nothing
// (ErrEmptyExpansion) are skipped, and other expansion failures are kept
// verbatim.
func EffectiveProtectedPaths(b Baseline, overrideDeny []string) []string {
	overrides := BuildOverrideLookup(overrideDeny)
	var out []string
	for _, p := range b.ProtectedPaths {
		exp, err := ExpandPath(p)
		if err != nil {
			if errors.Is(err, ErrEmptyExpansion) {
				continue
			}
			out = append(out, p)
			continue
		}
		if overrides[exp] {
			continue
		}
		out = append(out, exp)
	}
	return out
}

// BuildOverrideLookup creates a set keyed by both the raw and expanded
// form of each override_deny entry, so overrides work as bare basenames
// (e.g. ".env") or absolute paths. Shared by EffectiveProtectedPaths
// and the workdir-protected resolver to keep the override-keying policy
// in one place.
func BuildOverrideLookup(overrideDeny []string) map[string]bool {
	overrides := make(map[string]bool, len(overrideDeny))
	for _, o := range overrideDeny {
		overrides[o] = true
		if exp, err := ExpandPath(o); err == nil {
			overrides[exp] = true
		}
	}
	return overrides
}
