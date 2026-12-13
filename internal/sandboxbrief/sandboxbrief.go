// Package sandboxbrief holds the single-source briefing text that omac
// injects into a launched harness so the agent knows it runs inside the
// omac sandbox. The text is embedded so it ships with the binary and is
// edited in exactly one place (brief.md).
package sandboxbrief

import (
	_ "embed"
	"fmt"
	"sort"
	"strings"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/toolcache"
)

//go:embed brief.md
var defaultBrief string

// microVMBrief replaces the introduction and the bullets that describe the
// host sandbox for the microvm runtime; the bullets named in
// sharedBullets are taken from brief.md.
//
//go:embed brief-microvm.md
var microVMBrief string

// sharedBullets are the brief.md bullets that hold in the microvm runtime
// too, by their bold title.
var sharedBullets = []string{"Protected paths", "Capabilities", "Intent", "Changing the rules"}

// profilePlaceholder marks where brief.md names the sandbox profile file. The
// file's location depends on XDG_CONFIG_HOME, so it is filled in at run time.
const profilePlaceholder = "{{SANDBOX_PROFILE}}"

// Default returns the compiled-in briefing text with the sandbox profile path
// filled in.
func Default() string {
	return strings.ReplaceAll(defaultBrief, profilePlaceholder, pathutil.SandboxProfileHint("default.json"))
}

// DefaultMicroVM returns the briefing for the microvm runtime.
func DefaultMicroVM() string {
	var b strings.Builder
	b.WriteString(strings.TrimRight(microVMBrief, "\n"))
	b.WriteString("\n")
	for _, title := range sharedBullets {
		b.WriteString(bullet(defaultBrief, title))
	}
	return strings.ReplaceAll(b.String(), profilePlaceholder, pathutil.SandboxProfileHint("default.json"))
}

// bullet returns the line of brief starting with "- **title", or "".
func bullet(brief, title string) string {
	for _, line := range strings.SplitAfter(brief, "\n") {
		if strings.HasPrefix(line, "- **"+title) {
			return line
		}
	}
	return ""
}

// Resolve returns override when it has non-whitespace content, otherwise
// the embedded Default. This is the precedence rule for the optional
// config.yaml `sandbox.briefing` value: any text wins; empty/unset uses
// the default.
func Resolve(override string) string {
	return ResolveFor(override, false)
}

// ResolveFor is Resolve with the default chosen for the runtime: the
// microvm runtime gets DefaultMicroVM.
func ResolveFor(override string, microVM bool) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	if microVM {
		return DefaultMicroVM()
	}
	return Default()
}

// MicroVMCacheGuidance replaces CacheGuidance for the microvm runtime,
// where the tool cache variables point at the VM's cache disk.
func MicroVMCacheGuidance() string {
	return "\n## Tool cache\n\n" +
		"The tool cache variables (`OMAC_CACHE_DIR`, `GOCACHE`, `GOMODCACHE`, `NPM_CONFIG_CACHE`, `PIP_CACHE_DIR`, `CARGO_HOME`, `UV_CACHE_DIR`, `UV_TOOL_DIR`, `UV_TOOL_BIN_DIR`, `XDG_CACHE_HOME`) " +
		"point at `/var/cache/omac/tools` on the VM's cache disk, which is kept across sessions. Write caches through them; " +
		"a cache under a Mac folder you can see would mix Linux builds into the Mac's files.\n"
}

// CacheGuidance renders the cache paragraph appended to every briefing
// (default or custom) so an override can never suppress it. It names
// the actual cache path/mode selected for this launch, the OMAC_CACHE_*
// selectors, every tool-specific variable omac injects, and explains
// that hardcoded host cache locations are denied by the sandbox.
func CacheGuidance(dir string, mode toolcache.Mode) string {
	env := toolcache.Environment(dir, mode)
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "\n## Tool cache\n\n")
	fmt.Fprintf(&b, "omac redirects every tool's cache into a sandbox-granted directory: `%s` (mode `%s`). ", dir, mode)
	fmt.Fprintf(&b, "The selector variables `OMAC_CACHE_DIR` and `OMAC_CACHE_MODE` name this directory and mode; ")
	fmt.Fprintf(&b, "the tool-specific variables below all point underneath `OMAC_CACHE_DIR`:\n\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "- `%s` → `%s`\n", k, env[k])
	}
	fmt.Fprintf(&b, "\nHardcoded host cache locations (e.g. `~/.cache`, `~/Library/Caches`, `~/.cargo`, `~/.npm`) ")
	fmt.Fprintf(&b, "are denied by the sandbox: write through the variables above instead of touching host paths.\n")
	fmt.Fprintf(&b, "\nuv cannot download Python here; use an interpreter installed on the host, or set ")
	fmt.Fprintf(&b, "`UV_PYTHON_INSTALL_DIR=$OMAC_CACHE_DIR/uv/python` and `UV_PYTHON_BIN_DIR=$OMAC_CACHE_DIR/uv/bin` ")
	fmt.Fprintf(&b, "in this session (this hides the host's interpreters).\n")
	return b.String()
}
