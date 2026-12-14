package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// defaultLogName is the single growing file that accumulates the trail
// across restarts. A per-event run_id keeps runs distinguishable.
const defaultLogName = "audit.jsonl"

// DefaultDir resolves the persistent, central, host-level directory for the
// audit trail. It must survive restarts and live outside the ephemeral
// per-run runtime dir. Resolution (design D7):
//
//   - $XDG_STATE_HOME/omac/audit when the variable is set: pathutil.StateDir
//     owns the value, so the audit dir follows the same redirect as the
//     sandbox log (omac refuses to start on a relative value, so it is
//     always absolute here)
//   - macOS default: $HOME/Library/Logs/omac/audit
//   - other systems: pathutil.StateDir's default $HOME/.local/state/omac/audit
//   - fallback (no home): ${TMPDIR}/omac/audit, with persistNotGuaranteed=true
//
// The returned dir is not yet created; DefaultPath / the sink create it.
func DefaultDir() (dir string, persistNotGuaranteed bool) {
	if os.Getenv("XDG_STATE_HOME") != "" {
		dir, err := pathutil.StateDir()
		if err != nil {
			return filepath.Join(os.TempDir(), "omac", "audit"), true
		}
		return filepath.Join(dir, "audit"), false
	}
	return homeDefaultDir()
}

// homeDefaultDir resolves the audit dir when XDG_STATE_HOME does not
// redirect it: macOS keeps ~/Library/Logs/omac, other systems share
// pathutil's state directory below $HOME.
func homeDefaultDir() (dir string, persistNotGuaranteed bool) {
	if runtime.GOOS == "darwin" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, "Library", "Logs", "omac", "audit"), false
		}
		return filepath.Join(os.TempDir(), "omac", "audit"), true
	}
	// HomeStateDir, not StateDir: homeDefaultDir must stay blind to an
	// XDG_STATE_HOME redirect because HomeDefaultPath reports the
	// pre-redirect location.
	dir, err := pathutil.HomeStateDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "omac", "audit"), true
	}
	return filepath.Join(dir, "audit"), false
}

// HomeDefaultPath returns the audit log path omac resolves when
// XDG_STATE_HOME does not redirect it — where runs from before a
// redirect are recorded. `omac diagnose` points there when the trail at
// the current path is empty.
func HomeDefaultPath() (path string, persistNotGuaranteed bool) {
	dir, warn := homeDefaultDir()
	return filepath.Join(dir, defaultLogName), warn
}

// DefaultPath returns the default audit log file path (DefaultDir joined
// with the default filename) and whether persistence is guaranteed. The
// directory is not created here.
func DefaultPath() (path string, persistNotGuaranteed bool) {
	dir, warn := DefaultDir()
	return filepath.Join(dir, defaultLogName), warn
}

// EffectivePath returns the resolved log path for a Config: the explicit
// Path when set, else DefaultPath. Returns "" when auditing is disabled.
// Callers use this to pass the same path down to the sandbox subprocess.
func EffectivePath(cfg Config) string {
	if !cfg.Enabled {
		return ""
	}
	if cfg.Path != "" {
		return cfg.Path
	}
	p, _ := DefaultPath()
	return p
}

// ensureDir creates the parent directory of path with mode 0700.
func ensureDir(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("audit: create dir %s: %w", dir, err)
	}
	return nil
}
