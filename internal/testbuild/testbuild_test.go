package testbuild

import (
	"os"
	"path/filepath"
	"testing"
)

// TestBinaryBuildsWhenGitFails stands in for a checkout that git rejects, as
// on the E2E WSL2 runners, where git exits 128. The probe module has its own
// .git directory, so go build asks git for VCS information no matter where
// this source tree came from.
func TestBinaryBuildsWhenGitFails(t *testing.T) {
	moduleDir := t.TempDir()
	writeFile(t, filepath.Join(moduleDir, "go.mod"), "module probe\n\ngo 1.26\n", 0o644)
	writeFile(t, filepath.Join(moduleDir, "main.go"), "package main\n\nfunc main() {}\n", 0o644)
	if err := os.Mkdir(filepath.Join(moduleDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}

	fakeGitDir := t.TempDir()
	writeFile(t, filepath.Join(fakeGitDir, "git"), "#!/bin/sh\necho 'fatal: detected dubious ownership in repository' >&2\nexit 128\n", 0o755)
	t.Setenv("PATH", fakeGitDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GOFLAGS", "")

	bin := Binary(t, Build{Package: ".", Name: "probe", Dir: moduleDir})

	assertExecutable(t, bin, "probe")

	t.Run("extra flags cannot enable VCS stamping", func(t *testing.T) {
		bin := Binary(t, Build{
			Package: ".",
			Name:    "probe",
			Dir:     moduleDir,
			Flags:   []string{"-buildvcs=true"},
		})
		assertExecutable(t, bin, "probe")
	})
}

func TestOmacBuildsOmac(t *testing.T) {
	assertExecutable(t, Omac(t), "omac")
}

func assertExecutable(t *testing.T, bin, wantName string) {
	t.Helper()
	info, err := os.Stat(bin)
	if err != nil {
		t.Fatalf("%q does not exist: %v", bin, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Errorf("%q is not executable", bin)
	}
	if filepath.Base(bin) != wantName {
		t.Errorf("got %q, want a file named %s", bin, wantName)
	}
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}
