package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
)

func writePolicyProfile(t *testing.T, name, body string) {
	t.Helper()
	dir := filepath.Join(os.Getenv("HOME"), ".config", "omac", "sandbox-profiles")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParseLaunchArgsProfile(t *testing.T) {
	for _, command := range []string{"start", "continue", "resume"} {
		opts, code := parseLaunchArgs(command, []string{"claude", "--profile", "strict"}, devnullEnv(t))
		if code != ExitOK || opts.policyProfile == nil || *opts.policyProfile != "strict" {
			t.Errorf("omac %s --profile strict = %v, code %d", command, opts.policyProfile, code)
		}
	}
	if opts, _ := parseLaunchArgs("start", nil, devnullEnv(t)); opts.policyProfile != nil {
		t.Errorf("policyProfile = %q without --profile, want nil", *opts.policyProfile)
	}
	for _, args := range [][]string{{"--profile", ""}, {"--profile", "strict", "--no-sandbox"}} {
		if _, code := parseLaunchArgs("start", args, devnullEnv(t)); code != ExitMisuse {
			t.Errorf("omac start %q = code %d, want ExitMisuse", args, code)
		}
	}
}

func TestPlanWithPolicyRef(t *testing.T) {
	isolateHome(t)
	writePolicyProfile(t, "strict", `{"meta": {"name": "strict"}, "workdir": {"access": "none"}}`)
	plan, err := resolveSandboxPlan(config.DefaultLauncherConfig(), "")
	if err != nil {
		t.Fatal(err)
	}

	got, err := plan.withPolicyRef("strict")
	if err != nil {
		t.Fatal(err)
	}
	if got.Policy == nil || got.Policy.Meta.Name != "strict" {
		t.Errorf("Policy = %+v, want strict", got.Policy)
	}
	if ref, _ := got.Launcher.PolicyRef(); ref != "strict" || got.PolicyRef != "strict" {
		t.Errorf("launched with policy %q, plan says %q, want strict", ref, got.PolicyRef)
	}
	if i := slices.Index(got.Launcher.Command, "default"); i >= 0 {
		t.Errorf("the default policy is still in %q", got.Launcher.Command)
	}
}

// --profile asks for exact grants, so a start that cannot apply them stops.
func TestStartRefusesAProfileItCannotApply(t *testing.T) {
	cases := []struct {
		name, profile string
		flags         []string
		want          string
	}{
		{name: "missing", profile: "nosuch", want: `"nosuch" not found`},
		{name: "broken", profile: "broken", want: "broken.json"},
		{name: "outside the profile folder", profile: "../../elsewhere", want: "outside the trusted directory"},
		{name: "a launcher that is not omac's sandbox", profile: "strict", flags: []string{"--sandbox", "no-sandbox-debug"}, want: "no effect"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			writePolicyProfile(t, "strict", `{"meta": {"name": "strict"}}`)
			writePolicyProfile(t, "broken", `{"no_such_field": 1}`)
			env, stderr := launchTestEnv(t, t.TempDir())
			args := append([]string{"--profile", tc.profile, "--inner", "/usr/bin/true"}, tc.flags...)
			if code := runStart(args, env); code != ExitConfigInvalid {
				t.Errorf("code = %d, want ExitConfigInvalid", code)
			}
			if out := stderr(); !strings.Contains(out, tc.want) {
				t.Errorf("stderr = %q, want it to say %q", out, tc.want)
			}
		})
	}
}

func TestContinueHintRepeatsProfile(t *testing.T) {
	claude, _ := config.LookupHarness("claude")
	env, stderr := launchTestEnv(t, t.TempDir())
	profile := "strict"
	printContinueHint(env, claude, policyProfileFlag(launchOpts{policyProfile: &profile}), "ses-1", nil)
	printContinueHint(env, claude, nil, "ses-2", nil)
	want := "\nTo resume this session: omac continue claude --profile 'strict' -s ses-1\n" +
		"\nTo resume this session: omac continue claude -s ses-2\n"
	if got := stderr(); got != want {
		t.Errorf("hints = %q, want %q", got, want)
	}
}
