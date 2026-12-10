package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
)

var hostProtectedArgv = []string{"omac", "sandbox", "run", "--profile", "default", "--", "opencode"}

func nativePlan(p *sandboxprofile.Profile) sandboxPlan {
	return sandboxPlan{Native: true, PolicyRef: "default", Policy: p}
}

// The sandbox child expands "$XDG_STATE_HOME/omac" in its own env, where the
// OpenCode v2 pin points XDG_STATE_HOME into the per-launch tmp. Walks the
// whole path: the parent's argv, the child's flag parsing under the pinned
// env, and the child's grant resolution.
func TestOpenCodePinKeepsHostStateDirProtected(t *testing.T) {
	hostState := t.TempDir()
	t.Setenv("XDG_STATE_HOME", hostState)
	hostOmacState := filepath.Join(hostState, "omac")
	if err := os.MkdirAll(hostOmacState, 0o700); err != nil {
		t.Fatal(err)
	}
	pin := &openCodeServicePin{StateDir: filepath.Join(t.TempDir(), "opencode-state")}
	extra := map[string]string{}
	pin.apply(extra)

	argv := injectHostProtectedPaths(hostProtectedArgv, extra, nativePlan(&sandboxprofile.Profile{}))

	t.Setenv("XDG_STATE_HOME", pin.StateDir)
	flags, err := sandboxprofile.ParseFlags(argv[3:])
	if err != nil {
		t.Fatal(err)
	}
	profile, _ := sandboxprofile.Merge(&sandboxprofile.Profile{
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}, flags)
	g, err := sandboxrun.ResolveGrants(profile, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.ProtectedPaths, hostOmacState) {
		t.Errorf("the host state dir %s must stay protected under the OpenCode pin; protected: %v", hostOmacState, g.ProtectedPaths)
	}
}

func TestInjectHostProtectedPathsSkipsUnchangedEnv(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/host/state")
	t.Setenv("XDG_CONFIG_HOME", "")
	cases := map[string]map[string]string{
		"no override":             {"TMPDIR": "/tmp/launch"},
		"same value as host":      {"XDG_STATE_HOME": "/host/state"},
		"variable unset on host":  {"XDG_CONFIG_HOME": "/tmp/launch/config"},
		"unrelated variable only": {"OPENCODE_CONFIG_DIR": "/tmp/launch/oc"},
	}
	for name, extra := range cases {
		if got := injectHostProtectedPaths(hostProtectedArgv, extra, nativePlan(nil)); !slices.Equal(got, hostProtectedArgv) {
			t.Errorf("%s: argv changed to %v", name, got)
		}
	}
}

func TestInjectHostProtectedPathsHonorsOverrideDeny(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/host/state")
	extra := map[string]string{"XDG_STATE_HOME": "/tmp/launch/state"}
	plan := nativePlan(&sandboxprofile.Profile{Filesystem: sandboxprofile.Filesystem{
		OverrideDeny: []string{"/host/state/omac"},
	}})
	if got := injectHostProtectedPaths(hostProtectedArgv, extra, plan); containsPair(got, "--deny-literal", "/host/state/omac") {
		t.Errorf("an override_deny entry must stay lifted: %v", got)
	}
}

func TestInjectHostProtectedPathsNeedsNativeSandbox(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/host/state")
	extra := map[string]string{"XDG_STATE_HOME": "/tmp/launch/state"}
	if got := injectHostProtectedPaths(hostProtectedArgv, extra, sandboxPlan{Native: false}); !slices.Equal(got, hostProtectedArgv) {
		t.Errorf("an external launcher does not parse --deny-literal: %v", got)
	}
	if got := injectHostProtectedPaths(hostProtectedArgv, extra, nativePlan(nil)); !containsPair(got, "--deny-literal", "/host/state/omac") {
		t.Errorf("native launch must protect the host state dir: %v", got)
	}
}
