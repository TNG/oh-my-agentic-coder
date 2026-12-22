package sandboxprofile

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// TestSecurityBaselineDoesNotGrantHostTmp asserts that no platform baseline
// grants write access to the shared host temp root.
func TestSecurityBaselineDoesNotGrantHostTmp(t *testing.T) {
	if slices.Contains(linuxBaseline().Write, "$TMPDIR") {
		t.Error("linux baseline grants $TMPDIR write: this re-exposes the host /tmp " +
			"(when $TMPDIR=/tmp) and suppresses the private --tmpfs /tmp that protects it")
	}

	// "/private/tmp" is the same directory as "/tmp" on macOS, where /tmp is
	// a symlink; both spellings count.
	for name, b := range map[string]Baseline{
		"linux":  linuxBaseline(),
		"darwin": darwinBaseline(),
	} {
		for _, p := range []string{"/tmp", "/private/tmp"} {
			if slices.Contains(b.Write, p) {
				t.Errorf("%s baseline grants write on %s: the confined agent shares the host temp directory with every other session on the machine, including omac's own runtime sockets", name, p)
			}
		}
	}
}

// notGrants are the list fields that open nothing. Any other list field, a
// future one included, counts as a grant.
var notGrants = []string{"ProtectedPaths", "WorkdirProtected", "Deny", "DenyLiteral", "OverrideDeny", "RegistryConfig"}

func grantLists(source string, fields any) map[string][]string {
	lists := map[string][]string{}
	value := reflect.ValueOf(fields)
	for i := range value.NumField() {
		name := value.Type().Field(i).Name
		if entries, ok := value.Field(i).Interface().([]string); ok && !slices.Contains(notGrants, name) {
			lists[source+" "+name] = entries
		}
	}
	return lists
}

const launcherTmp = "/launcher/tmp"

// opensTempTree reports whether a grant entry is a temp tree, a folder above
// one or a folder inside one. It compares expanded paths, as a launch does:
// $TMPDIR, ${TMPDIR} and $TMPDIR/.. are all valid entries.
func opensTempTree(t *testing.T, entry string) bool {
	t.Helper()
	path, err := ExpandPath(entry)
	if err != nil {
		t.Fatalf("expand %q: %v", entry, err)
	}
	return slices.ContainsFunc(append(TempTrees(), launcherTmp), func(tree string) bool {
		return pathutil.UnderCanonical(tree, path) || pathutil.UnderCanonical(path, tree)
	})
}

func TestOpensTempTree(t *testing.T) {
	t.Setenv("HOME", "/home/u")
	t.Setenv("TMPDIR", launcherTmp)
	for entry, want := range map[string]bool{
		"/tmp":              true,
		"/tmp/":             true,
		"/":                 true,
		"/var":              true,
		"/private/var/":     true,
		"/var/folders/ab/T": true,
		"$TMPDIR":           true,
		"${TMPDIR}/sub":     true,
		"$TMPDIR/..":        true,
		"~/../../tmp":       true,
		"/var/db":           false,
		"/tmpfiles":         false,
		"/usr":              false,
		"~/.local/bin":      false,
	} {
		if got := opensTempTree(t, entry); got != want {
			t.Errorf("opensTempTree(%q) = %t, want %t", entry, got, want)
		}
	}
}

// TestSecurityBaselineGrantsNoTempTree asserts that nothing every default
// session gets opens a temp or cache tree: not a platform baseline and not
// the default profile.
func TestSecurityBaselineGrantsNoTempTree(t *testing.T) {
	t.Setenv("HOME", "/home/u")
	t.Setenv("TMPDIR", launcherTmp)
	lists := grantLists("linux baseline", linuxBaseline())
	maps.Copy(lists, grantLists("darwin baseline", darwinBaseline()))
	maps.Copy(lists, grantLists("default profile", DefaultProfile().Filesystem))
	for _, checked := range []string{"linux baseline Read", "darwin baseline Write", "default profile AllowUnixDir"} {
		if _, ok := lists[checked]; !ok {
			t.Errorf("the guard does not look at %s", checked)
		}
	}

	for list, entries := range lists {
		for _, entry := range entries {
			if opensTempTree(t, entry) {
				t.Errorf("%s entry %q opens a temp tree: every session would share it with host programs, skill sidecars and other sessions", list, entry)
			}
		}
	}
}
