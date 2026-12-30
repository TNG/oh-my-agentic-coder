package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var docFlag = regexp.MustCompile("--[a-z][a-z-]*")

// deregisterFlags asks `omac deregister --help` for the flags it accepts,
// spelled as the docs spell them ("--purge-secrets").
func deregisterFlags(t *testing.T) map[string]bool {
	t.Helper()
	env, read := captureEnv(t, t.TempDir())
	runDeregister([]string{"--help"}, env)
	help, _ := read()
	// --help is not a flag of the command: parseFlags answers it for all.
	flags := map[string]bool{"--help": true}
	for _, m := range regexp.MustCompile(`(?m)^  -([a-z][a-z-]*)`).FindAllStringSubmatch(help, -1) {
		flags["--"+m[1]] = true
	}
	if len(flags) == 1 {
		t.Fatalf("found no flags in the help text:\n%s", help)
	}
	return flags
}

// TestDocsNameOnlyExistingDeregisterFlags catches a docs page that shows an
// `omac deregister` command with a flag the command does not have, for
// example after a flag was renamed.
func TestDocsNameOnlyExistingDeregisterFlags(t *testing.T) {
	flags := deregisterFlags(t)
	const docs = "../../docs"
	commands := 0
	err := filepath.WalkDir(docs, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".md" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if !strings.Contains(line, "omac deregister") {
				continue
			}
			commands++
			for _, flag := range docFlag.FindAllString(line, -1) {
				if !flags[flag] {
					t.Errorf("%s:%d names %s on a line about `omac deregister`, which has no such flag (see `omac deregister --help`)",
						path, i+1, flag)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if commands == 0 {
		t.Fatalf("no page under %s mentions `omac deregister`; the test looks in the wrong place", docs)
	}
}

// TestCLIReferenceListsEveryDeregisterFlag fails when `omac deregister` gains
// a flag that the CLI reference does not list.
func TestCLIReferenceListsEveryDeregisterFlag(t *testing.T) {
	const page = "../../docs/usage/cli.md"
	raw, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	section, ok := markdownSection(string(raw), "omac deregister")
	if !ok {
		t.Fatalf("%s has no section %q", page, "omac deregister")
	}
	flags := deregisterFlags(t)
	delete(flags, "--help")
	for flag := range flags {
		if !strings.Contains(section, "`"+flag) {
			t.Errorf("%s: section %q does not list %s; update the page", page, "omac deregister", flag)
		}
	}
}
