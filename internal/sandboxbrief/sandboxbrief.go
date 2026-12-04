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

// profilePlaceholder marks where brief.md names the sandbox profile file. The
// file's location depends on XDG_CONFIG_HOME, so it is filled in at run time.
const profilePlaceholder = "{{SANDBOX_PROFILE}}"

// Default returns the compiled-in briefing text with the sandbox profile path
// filled in.
func Default() string {
	return strings.ReplaceAll(defaultBrief, profilePlaceholder, pathutil.SandboxProfileHint("default.json"))
}

// Resolve returns override when it has non-whitespace content, otherwise
// the embedded Default. This is the precedence rule for the optional
// config.yaml `sandbox.briefing` value: any text wins; empty/unset uses
// the default.
func Resolve(override string) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	return Default()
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
