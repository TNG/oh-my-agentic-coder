package sandboxprofile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrEmptyExpansion marks a path whose variables expanded to nothing
// (e.g. `$TMPDIR` when TMPDIR is unset) or whose leading variable
// segment expanded to nothing (e.g. `$XDG_CONFIG_HOME/omac` when
// XDG_CONFIG_HOME is unset). Callers treat it as skippable rather than
// fatal.
var ErrEmptyExpansion = errors.New("path expands to empty string")

// ExpandPath performs ~ and $VAR / ${VAR} expansion on a single path
// entry, evaluated in the supervisor's environment, and absolutizes
// the result against the current directory. A path whose leading segment
// starts with a variable and expands to nothing returns ErrEmptyExpansion
// so it never becomes a root-relative path. It does not require the path
// to exist.
func ExpandPath(p string) (string, error) {
	return ExpandPathAt("", p)
}

// ExpandPathAt is ExpandPath for an entry relative to base instead of the
// current directory: a relative result is joined to base, and $PWD names
// base. An empty base behaves like ExpandPath.
func ExpandPathAt(base, p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("empty path")
	}
	var homePrefix string
	if p == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("expand %q: %w", p, err)
		}
		p = home
	} else if strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("expand %q: %w", p, err)
		}
		homePrefix = home
		p = filepath.Join(home, p[2:])
	}
	expandVar := func(name string) string {
		if name == "PWD" && base != "" {
			return base
		}
		return os.Getenv(name)
	}
	if strings.HasPrefix(p, "$") {
		firstSeg, _, _ := strings.Cut(p, "/")
		if os.Expand(firstSeg, expandVar) == "" {
			return "", ErrEmptyExpansion
		}
	}
	p = os.Expand(p, expandVar)
	if p == "" || (homePrefix != "" && filepath.Clean(p) == filepath.Clean(homePrefix)) {
		return "", ErrEmptyExpansion
	}
	if base != "" && !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("absolutize %q: %w", p, err)
	}
	return abs, nil
}

// ExpandExisting expands every entry of paths relative to base (see
// ExpandPathAt) and returns those that exist on disk. Entries that expand
// but do not exist are skipped with a notice on w (missing grant targets
// are not fatal), as are entries whose variables expand to nothing (e.g.
// `$TMPDIR` on Linux, where TMPDIR is commonly unset). Other expansion
// failures produce an error.
func ExpandExisting(base string, paths []string, w io.Writer) ([]string, error) {
	var out []string
	for _, raw := range paths {
		p, err := ExpandPathAt(base, raw)
		if err != nil {
			if errors.Is(err, ErrEmptyExpansion) {
				if w != nil {
					fmt.Fprintf(w, "omac sandbox: notice: skipping path %q (expands to empty)\n", raw)
				}
				continue
			}
			return nil, fmt.Errorf("filesystem path %q: %w", raw, err)
		}
		if _, statErr := os.Lstat(p); statErr != nil {
			if os.IsNotExist(statErr) {
				if w != nil {
					fmt.Fprintf(w, "omac sandbox: notice: skipping nonexistent path %s\n", p)
				}
				continue
			}
			return nil, fmt.Errorf("filesystem path %q: %w", raw, statErr)
		}
		out = append(out, p)
	}
	return out, nil
}
