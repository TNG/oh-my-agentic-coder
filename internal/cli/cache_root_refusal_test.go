package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefuseCacheRootInsideWritableGrants(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	workdir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(workdir, ".cache"))

	t.Run("refuses when the root is inside a writable grant", func(t *testing.T) {
		var stderr bytes.Buffer
		code := refuseCacheRootInsideWritableGrants(&stderr, "start", false, workdir, t.TempDir())
		if code != ExitConfigInvalid {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitConfigInvalid, stderr.String())
		}
		msg := stderr.String()
		for _, want := range []string{
			"omac start",
			filepath.Join(workdir, ".cache", "omac"),
			workdir,
			"XDG_CACHE_HOME",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("message lacks %q: %q", want, msg)
			}
		}
	})

	t.Run("allows when the root is outside every grant", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		var stderr bytes.Buffer
		if code := refuseCacheRootInsideWritableGrants(&stderr, "start", false, workdir, t.TempDir()); code != ExitOK {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitOK, stderr.String())
		}
	})

	t.Run("allows when no sandbox will run", func(t *testing.T) {
		var stderr bytes.Buffer
		if code := refuseCacheRootInsideWritableGrants(&stderr, "start", true, workdir); code != ExitOK {
			t.Fatalf("code = %d, want %d; stderr %q", code, ExitOK, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}
	})
}
