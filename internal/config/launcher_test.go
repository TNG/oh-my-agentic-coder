package config

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestDataScopeTrust asserts that only the user's own config chooses the data
// scope: a cloned repository must not undo the user's choice of the workdir
// scope, and must not pin the default either.
func TestDataScopeTrust(t *testing.T) {
	const facadeOnly = "facade:\n  max_body_bytes: 4242\n"
	cases := []struct {
		name, user, project string
		wantErr             bool
		wantScope           string // "" means unset
	}{
		{name: "neither file"},
		{name: "user workdir", user: "data:\n  scope: workdir\n", wantScope: "workdir"},
		{name: "user global", user: "data:\n  scope: global\n", wantScope: "global"},
		{name: "user empty", user: "data:\n  scope: \"\"\n", wantErr: true},
		{name: "user unknown", user: "data:\n  scope: shared\n", wantErr: true},
		{name: "user without data", user: facadeOnly},
		{name: "project global", project: "data:\n  scope: global\n", wantErr: true},
		{name: "project workdir", project: "data:\n  scope: workdir\n", wantErr: true},
		{name: "project empty", project: "data:\n  scope: \"\"\n", wantErr: true},
		{name: "project without data", project: facadeOnly},
		{name: "user global, project workdir", user: "data:\n  scope: global\n", project: "data:\n  scope: workdir\n", wantErr: true},
		{name: "user workdir, project global", user: "data:\n  scope: workdir\n", project: "data:\n  scope: global\n", wantErr: true},
		{name: "user global, project without data", user: "data:\n  scope: global\n", project: facadeOnly, wantScope: "global"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			workdir := t.TempDir()
			if tc.user != "" {
				writeConfig(t, filepath.Join(home, ".config", "omac", GlobalFileName), tc.user)
			}
			if tc.project != "" {
				writeConfig(t, filepath.Join(workdir, ".opencode", "oh-my-agentic-coder.yaml"), tc.project)
			}

			lc, _, err := LoadLauncher(workdir)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("LoadLauncher accepted the config, data.scope = %s", scopeString(lc.Data.Scope))
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadLauncher: %v", err)
			}
			want := "unset"
			if tc.wantScope != "" {
				want = scopeString(&tc.wantScope)
			}
			if got := scopeString(lc.Data.Scope); got != want {
				t.Errorf("data.scope = %s, want %s", got, want)
			}
		})
	}
}

func scopeString(s *string) string {
	if s == nil {
		return "unset"
	}
	return strconv.Quote(*s)
}

func TestSandboxBriefingParsesFromYAML(t *testing.T) {
	const in = `
sandbox:
  default_profile: tng-default
  briefing: |
    custom sandbox note
`
	var lc LauncherConfig
	if err := yaml.Unmarshal([]byte(in), &lc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := "custom sandbox note\n"
	if lc.Sandbox.Briefing != want {
		t.Errorf("Sandbox.Briefing = %q; want %q", lc.Sandbox.Briefing, want)
	}
}

func TestSandboxBriefingEmptyWhenAbsent(t *testing.T) {
	var lc LauncherConfig
	if err := yaml.Unmarshal([]byte("sandbox:\n  default_profile: builtin\n"), &lc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if lc.Sandbox.Briefing != "" {
		t.Errorf("Sandbox.Briefing = %q; want empty", lc.Sandbox.Briefing)
	}
}

// TestSandboxProfilePolicyRef covers the launcher→policy mapping: a
// launcher profile's argv template is the ONLY place the policy reference
// is spelled, and the two namespaces must never be conflated (#173 — the
// default launcher profile is named "builtin" while its policy is
// "default").
func TestSandboxProfilePolicyRef(t *testing.T) {
	cases := []struct {
		name       string
		command    []string
		wantRef    string
		wantNative bool
	}{
		{
			name:       "separate args",
			command:    []string{"{{self}}", "sandbox", "run", "--profile", "strict", "--", "{{inner_cmd}}"},
			wantRef:    "strict",
			wantNative: true,
		},
		{
			name:       "inline form",
			command:    []string{"{{self}}", "sandbox", "run", "--profile=strict", "--", "{{inner_cmd}}"},
			wantRef:    "strict",
			wantNative: true,
		},
		{
			name:       "omitted profile defaults",
			command:    []string{"{{self}}", "sandbox", "run", "--open-port", "{{tcp_port}}", "--", "{{inner_cmd}}"},
			wantRef:    "default",
			wantNative: true,
		},
		{
			// A --profile appearing AFTER the separator belongs to the inner
			// command, not to `omac sandbox run`.
			name:       "profile after separator is the inner command's",
			command:    []string{"{{self}}", "sandbox", "run", "--", "tool", "--profile", "notmine"},
			wantRef:    "default",
			wantNative: true,
		},
		{
			name:       "external launcher is opaque",
			command:    []string{"ext-sandbox", "--profile", "custom.json", "--", "{{inner_cmd}}"},
			wantRef:    "",
			wantNative: false,
		},
		{
			// The no-sandbox debug profile runs the inner command directly.
			name:       "bare inner command is opaque",
			command:    []string{"{{inner_cmd}}", "{{inner_args}}"},
			wantRef:    "",
			wantNative: false,
		},
		{
			name:       "other sandbox subcommand is opaque",
			command:    []string{"{{self}}", "sandbox", "stage2", "--", "{{inner_cmd}}"},
			wantRef:    "",
			wantNative: false,
		},
		{
			name:       "empty command is opaque",
			command:    nil,
			wantRef:    "",
			wantNative: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref, native := SandboxProfile{Command: tc.command}.PolicyRef()
			if ref != tc.wantRef || native != tc.wantNative {
				t.Errorf("PolicyRef() = (%q, %v), want (%q, %v)", ref, native, tc.wantRef, tc.wantNative)
			}
		})
	}
}

func TestSandboxProfileWithPolicyRef(t *testing.T) {
	cases := []struct {
		name    string
		command []string
		want    []string
		wantOK  bool
	}{
		{
			name:    "separate args",
			command: []string{"{{self}}", "sandbox", "run", "--profile", "default", "--open-port", "1", "--", "{{inner_cmd}}"},
			want:    []string{"{{self}}", "sandbox", "run", "--profile", "strict", "--open-port", "1", "--", "{{inner_cmd}}"},
			wantOK:  true,
		},
		{
			name:    "inline, and given twice",
			command: []string{"{{self}}", "sandbox", "run", "--open-port", "1", "--profile=a", "--profile", "b", "--", "{{inner_cmd}}"},
			want:    []string{"{{self}}", "sandbox", "run", "--profile", "strict", "--open-port", "1", "--", "{{inner_cmd}}"},
			wantOK:  true,
		},
		{
			name:    "omitted, and the inner command keeps its own --profile",
			command: []string{"{{self}}", "sandbox", "run", "--", "env", "--profile", "inner"},
			want:    []string{"{{self}}", "sandbox", "run", "--profile", "strict", "--", "env", "--profile", "inner"},
			wantOK:  true,
		},
		{
			name:    "a launcher omac cannot see into",
			command: []string{"box", "--profile", "default", "--", "{{inner_cmd}}"},
			want:    []string{"box", "--profile", "default", "--", "{{inner_cmd}}"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.command)
			got, ok := SandboxProfile{Command: tc.command}.WithPolicyRef("strict")
			if ok != tc.wantOK || !slices.Equal(got.Command, tc.want) {
				t.Errorf("WithPolicyRef() = (%q, %v), want (%q, %v)", got.Command, ok, tc.want, tc.wantOK)
			}
			if !slices.Equal(tc.command, before) {
				t.Errorf("the configured command was changed to %q", tc.command)
			}
		})
	}
}

// The folder that holds the facade socket also holds the sidecars' logs and
// pid files. The session needs the socket, not the folder.
func TestBuiltinLauncherGrantsOnlyTheSocket(t *testing.T) {
	command := DefaultLauncherConfig().Sandbox.Profiles["builtin"].Command

	socket := slices.Index(command, "{{socket}}")
	if socket < 1 || command[socket-1] != "--allow-file" {
		t.Errorf("builtin command %v must grant the socket with --allow-file {{socket}}", command)
	}
	for _, token := range command {
		if strings.Contains(token, "{{socket_dir}}") {
			t.Errorf("builtin command %v grants the socket's folder", command)
		}
	}
}

// The shipped default launcher profile is the case the bug was about.
func TestDefaultLauncherProfilePolicyRefIsDefault(t *testing.T) {
	prof, ok := DefaultLauncherConfig().Sandbox.Profiles["builtin"]
	if !ok {
		t.Fatal(`the default config must ship a "builtin" launcher profile`)
	}
	ref, native := prof.PolicyRef()
	if !native {
		t.Error("builtin must be recognized as omac's native sandbox")
	}
	if ref != "default" {
		t.Errorf("builtin policy ref = %q, want default (NOT the launcher name)", ref)
	}
}
