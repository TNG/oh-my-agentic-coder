package sandboxbrief

import (
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/toolcache"
)

func TestCacheGuidanceNamesPathModeAndAllVars(t *testing.T) {
	const dir = "/sandbox/cache/dir"
	got := CacheGuidance(dir, toolcache.ModePersistent)
	for _, want := range []string{
		dir,
		"persistent",
		"OMAC_CACHE_DIR",
		"OMAC_CACHE_MODE",
		"XDG_CACHE_HOME",
		"GOCACHE",
		"GOMODCACHE",
		"NPM_CONFIG_CACHE",
		"PIP_CACHE_DIR",
		"CARGO_HOME",
		"UV_CACHE_DIR",
		"UV_TOOL_DIR",
		"UV_TOOL_BIN_DIR",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("CacheGuidance missing %q;\ngot:\n%s", want, got)
		}
	}
	if !strings.Contains(got, dir+"/xdg") && !strings.Contains(got, dir+"\\xdg") {
		t.Errorf("CacheGuidance should reference the XDG subdir under %q;\ngot:\n%s", dir, got)
	}
}

func TestCacheGuidanceExplainsHardcodedHostCachesDenied(t *testing.T) {
	got := CacheGuidance("/c", toolcache.ModeEphemeral)
	if !strings.Contains(strings.ToLower(got), "denied") {
		t.Errorf("CacheGuidance should explain hardcoded host caches are denied;\ngot:\n%s", got)
	}
	if !strings.Contains(strings.ToLower(got), "hardcoded") && !strings.Contains(strings.ToLower(got), "host") {
		t.Errorf("CacheGuidance should mention hardcoded/host caches;\ngot:\n%s", got)
	}
}

func TestCacheGuidanceExplainsHowToGetMissingPython(t *testing.T) {
	got := CacheGuidance("/c", toolcache.ModePersistent)
	for _, want := range []string{
		"uv cannot download Python",
		"installed on the host",
		"UV_PYTHON_INSTALL_DIR=$OMAC_CACHE_DIR/uv/python",
		"UV_PYTHON_BIN_DIR=$OMAC_CACHE_DIR/uv/bin",
		"in this session",
		"hides the host's interpreters",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("CacheGuidance missing %q;\ngot:\n%s", want, got)
		}
	}
}

func TestDefaultNonEmpty(t *testing.T) {
	got := Default()
	if strings.TrimSpace(got) == "" {
		t.Fatal("Default() returned empty briefing")
	}
	if !strings.Contains(got, "omac sandbox") {
		t.Errorf("Default() missing expected phrase 'omac sandbox'; got:\n%s", got)
	}
}

func TestResolveUsesOverrideWhenSet(t *testing.T) {
	const custom = "custom briefing text"
	if got := Resolve(custom); got != custom {
		t.Errorf("Resolve(%q) = %q; want the override", custom, got)
	}
}

func TestResolveFallsBackToDefault(t *testing.T) {
	for _, in := range []string{"", "   ", "\n\t "} {
		if got := Resolve(in); got != Default() {
			t.Errorf("Resolve(%q) = %q; want Default()", in, got)
		}
	}
}

// The microvm briefing takes its shared bullets from brief.md by title, so
// renaming one there must not silently drop it here.
func TestMicroVMBriefingHasEverySharedBullet(t *testing.T) {
	text := DefaultMicroVM()
	for _, title := range sharedBullets {
		if bullet(defaultBrief, title) == "" {
			t.Errorf("brief.md has no bullet %q", title)
		}
		if !strings.Contains(text, "- **"+title) {
			t.Errorf("microvm briefing lacks %q", title)
		}
	}
	for _, want := range []string{"Linux virtual machine", "sudo", "omac guest connect", "no network device"} {
		if !strings.Contains(text, want) {
			t.Errorf("microvm briefing lacks %q", want)
		}
	}
	for _, hostOnly := range []string{"Seatbelt", "bubblewrap", "{{SANDBOX_PROFILE}}"} {
		if strings.Contains(text, hostOnly) {
			t.Errorf("microvm briefing mentions %q", hostOnly)
		}
	}
	if ResolveFor("custom", true) != "custom" || ResolveFor("", true) != text {
		t.Error("ResolveFor does not honor the override or pick the microvm default")
	}
}
