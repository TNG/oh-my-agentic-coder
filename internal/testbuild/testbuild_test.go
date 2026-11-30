package testbuild

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOmacBuildsWhenGitFails stands in for a checkout that git rejects, as on
// the E2E WSL2 runners, where git exits 128.
func TestOmacBuildsWhenGitFails(t *testing.T) {
	fakeGitDir := t.TempDir()
	fakeGit := "#!/bin/sh\necho 'fatal: detected dubious ownership in repository' >&2\nexit 128\n"
	if err := os.WriteFile(filepath.Join(fakeGitDir, "git"), []byte(fakeGit), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeGitDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	bin := Omac(t)

	info, err := os.Stat(bin)
	if err != nil {
		t.Fatalf("Omac returned %q, which does not exist: %v", bin, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Errorf("Omac returned %q, which is not executable", bin)
	}
	if filepath.Base(bin) != "omac" {
		t.Errorf("Omac returned %q, want a file named omac", bin)
	}
}
