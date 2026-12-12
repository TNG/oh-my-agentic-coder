package fsserver

import (
	"path/filepath"
	"runtime"
	"strings"
)

// Policy is the file server's own access check. The process also runs
// under the Seatbelt profile the builtin runtime would apply, which is
// the guarantee; this check gives the guest clean EACCES answers and
// covers platforms without that kernel layer.
type Policy struct {
	// Protected paths are denied together with everything below them.
	Protected []string
	// NameGlobs deny any file or folder below an export whose name, or
	// the name of a folder on the way to it, matches (filepath.Match
	// syntax, e.g. ".env" or "*.key").
	NameGlobs []string
	// Lifted paths are exempt from NameGlobs (the override_deny entries).
	Lifted []string
}

type compiledPolicy struct {
	protected []string
	globs     []string
	lifted    map[string]bool
}

// foldCase is true where the disk ignores case by default, so ".ENV"
// opens ".env" and must be denied like it.
var foldCase = runtime.GOOS == "darwin"

func fold(s string) string {
	if foldCase {
		return strings.ToLower(s)
	}
	return s
}

func compilePolicy(p Policy) compiledPolicy {
	c := compiledPolicy{lifted: map[string]bool{}}
	for _, raw := range p.Protected {
		for _, form := range pathForms(raw) {
			c.protected = append(c.protected, fold(form))
		}
	}
	for _, g := range p.NameGlobs {
		c.globs = append(c.globs, fold(g))
	}
	for _, raw := range p.Lifted {
		for _, form := range pathForms(raw) {
			c.lifted[fold(form)] = true
		}
	}
	return c
}

// denied reports whether hostPath, which lies at or below the export
// root, may not be touched. rel are the path components below root.
func (c compiledPolicy) denied(root string, rel []string) bool {
	full := fold(joinHost(root, rel))
	for _, p := range c.protected {
		if full == p || strings.HasPrefix(full, strings.TrimSuffix(p, "/")+"/") {
			return true
		}
	}
	prefix := root
	for _, name := range rel {
		prefix = prefix + "/" + name
		if c.matchesGlob(name) && !c.lifted[fold(prefix)] {
			return true
		}
	}
	return false
}

func (c compiledPolicy) matchesGlob(name string) bool {
	name = fold(name)
	for _, g := range c.globs {
		if ok, _ := filepath.Match(g, name); ok {
			return true
		}
	}
	return false
}

func joinHost(root string, rel []string) string {
	if len(rel) == 0 {
		return root
	}
	return strings.TrimSuffix(root, "/") + "/" + strings.Join(rel, "/")
}

// pathForms returns the cleaned path and, when it differs, the path
// with symlinks in its longest existing prefix resolved (/tmp versus
// /private/tmp on macOS). The server compares against the resolved
// form, because export roots are resolved and walks never follow links.
func pathForms(p string) []string {
	clean := filepath.Clean(p)
	forms := []string{clean}
	if resolved := resolveExistingPrefix(clean); resolved != clean {
		forms = append(forms, resolved)
	}
	return forms
}

func resolveExistingPrefix(p string) string {
	rest := ""
	cur := p
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}
