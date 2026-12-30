package testenv

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestShortTmpDir(t *testing.T) {
	var dir string
	t.Run("make", func(t *testing.T) {
		dir = ShortTmpDir(t, "omac-testenv-")
		if filepath.Dir(dir) != "/tmp" || !strings.HasPrefix(filepath.Base(dir), "omac-testenv-") {
			t.Errorf("ShortTmpDir = %s, want a folder directly under /tmp", dir)
		}
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			t.Errorf("Stat(%s) = %v, %v", dir, fi, err)
		}
	})
	if dir == "" {
		return // skipped: /tmp is not writable here
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("%s still exists after its test: %v", dir, err)
	}
}

// A broken ~/.gitconfig stops git; with GitEnv, git does not read it.
func TestGitEnvIgnoresUserConfig(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(extra ...string) error {
		cmd := exec.Command("git", "config", "--list")
		cmd.Dir = home
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "GIT_") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, "HOME="+home, "XDG_CONFIG_HOME="+home)
		cmd.Env = append(cmd.Env, extra...)
		return cmd.Run()
	}
	if err := run(); err == nil {
		t.Fatal("git accepted the broken ~/.gitconfig; the test cannot show that GitEnv hides it")
	}
	if err := run(GitEnv()...); err != nil {
		t.Errorf("git with GitEnv: %v", err)
	}
}
