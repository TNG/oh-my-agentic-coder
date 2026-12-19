//go:build darwin

package sandboxrun

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	for out, want := range map[string]string{
		"2.4.1\n":                      "2.4.1",
		"opencode v2.4.1\n":            "2.4.1",
		"2.1.197 (Claude Code)\n":      "2.1.197",
		"codex-cli 0.142.5\n":          "0.142.5",
		"GitHub Copilot CLI 1.0.68.\n": "1.0.68",
		"0.80.6-beta.2":                "0.80.6-beta.2",
		"no version here":              "",
	} {
		if got := parseVersion(out); got != want {
			t.Errorf("parseVersion(%q) = %q, want %q", out, got, want)
		}
	}
}

func TestGuestHarnessPinsTheMacVersion(t *testing.T) {
	version := func(string) (string, error) { return "2.1.197", nil }
	h, err := guestHarness([]string{"/opt/homebrew/bin/claude", "--resume"}, "/Users/me", version, io.Discard)
	if err != nil || h == nil {
		t.Fatalf("got %+v, %v", h, err)
	}
	if h.Name != "claude-code" || h.Package != "@anthropic-ai/claude-code@2.1.197" || h.Command != "claude" {
		t.Fatalf("harness %+v", h)
	}
	if len(h.GuestOnly) != 1 || h.GuestOnly[0] != "/Users/me/.claude/.credentials.json" {
		t.Fatalf("guest-only %v", h.GuestOnly)
	}

	var warn strings.Builder
	h, _ = guestHarness([]string{"opencode"}, "/Users/me", func(string) (string, error) { return "", errors.New("exit status 1") }, &warn)
	if h.Package != "@opencode/cli" || !strings.Contains(warn.String(), "latest") || !strings.Contains(warn.String(), "exit status 1") {
		t.Fatalf("unknown version: %+v, %q", h, warn.String())
	}
	if len(h.GuestOnlyDirs) != 1 || h.GuestOnlyDirs[0].Path != "/Users/me/.local/share/opencode" ||
		strings.Join(h.GuestOnlyDirs[0].Shared, ",") != "auth.json,mcp-auth.json" {
		t.Fatalf("OpenCode's data folder: %+v", h.GuestOnlyDirs)
	}

	if h, err := guestHarness([]string{"uname", "-a"}, "/Users/me", version, io.Discard); h != nil || err != nil {
		t.Fatalf("a plain command: %+v, %v", h, err)
	}
}

func TestPlaceholderCleanupRemovesOnlyNewEmptyFiles(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	os.WriteFile(existing, nil, 0o600)
	created := filepath.Join(dir, "created")
	written := filepath.Join(dir, "written")
	cleanup := placeholderCleanup([]string{existing, created, written})
	os.WriteFile(created, nil, 0o600)
	os.WriteFile(written, []byte("data"), 0o600)
	cleanup()
	for path, want := range map[string]bool{existing: true, created: false, written: true} {
		if _, err := os.Stat(path); (err == nil) != want {
			t.Errorf("%s: present %v, want %v", filepath.Base(path), err == nil, want)
		}
	}
}
