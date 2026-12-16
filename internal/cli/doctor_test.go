package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/keychain"
	"github.com/TNG/oh-my-agentic-coder/internal/secrets"
	"github.com/TNG/oh-my-agentic-coder/internal/skillconfig"
	"github.com/TNG/oh-my-agentic-coder/internal/skillstate"
)

// writeWorkdirConfig writes an oh-my-agentic-coder.yaml into the workdir
// with a single sandbox profile whose command is the given argv template.
func writeWorkdirConfig(t *testing.T, workdir string, profileName string, command []string) {
	t.Helper()
	dir := filepath.Join(workdir, ".opencode")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Build YAML by hand to avoid pulling in yaml.v3 from the test.
	var sb strings.Builder
	sb.WriteString("sandbox:\n  default_profile: " + profileName + "\n  profiles:\n")
	sb.WriteString("    " + profileName + ":\n      command:\n")
	for _, c := range command {
		sb.WriteString("        - " + yamlScalar(c) + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "oh-my-agentic-coder.yaml"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeGlobalConfig writes ~/.config/omac/config.yaml with a single sandbox
// profile. Sandbox settings (profiles, default_profile) are trusted only from
// the global config, so tests that configure the sandbox runtime must use this.
func writeGlobalConfig(t *testing.T, profileName string, command []string) {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".config", "omac")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	sb.WriteString("sandbox:\n  default_profile: " + profileName + "\n  profiles:\n")
	sb.WriteString("    " + profileName + ":\n      command:\n")
	for _, c := range command {
		sb.WriteString("        - " + yamlScalar(c) + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// yamlScalar renders s as a double-quoted YAML scalar, escaping
// backslashes and double-quotes. Used for command tokens that contain
// braces ({{self}}) which YAML would otherwise parse as flow mappings.
func yamlScalar(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "\"", "\\\"")
	return "\"" + r.Replace(s) + "\""
}

// stageHomeWithCargoSentinels creates a fake HOME with mode-000 cargo
// config/credential sentinel files. Returns the home path.
func stageHomeWithCargoSentinels(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	cargo := filepath.Join(home, ".cargo")
	if err := os.MkdirAll(cargo, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config", "config.toml", "credentials", "credentials.toml"} {
		p := filepath.Join(cargo, name)
		if err := os.WriteFile(p, []byte("SENTINEL_CONTENT_"+name+"_DO_NOT_PRINT"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	}
	return home
}

func TestDoctorCacheRootsWarning(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	// A profile that grants Allow on ~/.cache and ~/Library/Caches,
	// plus Read on ~/.cache (still a warning) but NOT on ~/go (no warning
	// for ~/go Read here — that's covered separately).
	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--allow-file", "{{socket}}",
		"--read", "{{socket_dir}}",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// Stage a sandbox profile that grants cache roots.
	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "allow": ["~/.cache"],
	    "read":  ["~/Library/Caches"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK (warnings are advisory)", code)
	}
	if !strings.Contains(output, "~/.cache") {
		t.Errorf("doctor output missing ~/.cache warning; got:\n%s", output)
	}
	if !strings.Contains(output, "~/Library/Caches") {
		t.Errorf("doctor output missing ~/Library/Caches warning; got:\n%s", output)
	}
	if !strings.Contains(strings.ToLower(output), "impact") {
		t.Errorf("doctor output missing impact field; got:\n%s", output)
	}
	if !strings.Contains(strings.ToLower(output), "remediation") {
		t.Errorf("doctor output missing remediation field; got:\n%s", output)
	}
}

func TestDoctorCargoToolchainWarnings(t *testing.T) {
	home := stageHomeWithCargoSentinels(t)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--allow-file", "{{socket}}",
		"--read", "{{socket_dir}}",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// Profile granting Allow on ~/.cargo, ~/.rustup, ~/go (whole tool homes).
	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "allow": ["~/.cargo", "~/.rustup", "~/go"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK (advisory only)", code)
	}
	for _, want := range []string{"~/.cargo", "~/.rustup", "~/go"} {
		if !strings.Contains(output, want) {
			t.Errorf("doctor output missing %q warning; got:\n%s", want, output)
		}
	}
	// Cargo sentinel files must exist but their contents must never be printed.
	if strings.Contains(output, "SENTINEL_CONTENT") {
		t.Errorf("doctor leaked sentinel file contents:\n%s", output)
	}
	// Cargo remediation should explain the correct token template and how it
	// reaches the sandboxed harness without sidecar configuration.
	if !strings.Contains(output, ".cargo/config.toml") {
		t.Errorf("doctor output missing project .cargo/config.toml guidance; got:\n%s", output)
	}
	for _, want := range []string{
		"CARGO_REGISTRIES_<NAME>_TOKEN",
		"NAME is the registry key uppercased with '-' replaced by '_'",
		"environment.allow_vars",
		"sandboxed harness",
		"sidecar.env_passthrough",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("doctor output missing %q guidance; got:\n%s", want, output)
		}
	}
}

func TestDoctorCargoReadWarned(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// A Read grant for the whole Cargo home exposes host configuration and
	// credentials inside the sandbox.
	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "read": ["~/.cargo"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if !strings.Contains(output, "Read ~/.cargo") {
		t.Errorf("doctor did not warn on read-only Cargo-home grant; got:\n%s", output)
	}
	if !strings.Contains(output, "host Cargo configuration and credentials") {
		t.Errorf("doctor output missing Cargo Read impact; got:\n%s", output)
	}
}

func TestDoctorCargoBinReadNotWarned(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// The narrow runtime grant does not expose the whole Cargo home.
	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "read": ["~/.cargo/bin"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if strings.Contains(output, "host Cargo configuration and credentials") {
		t.Errorf("doctor warned on narrow Cargo runtime grant; got:\n%s", output)
	}
}

func TestDoctorCargoSentinelsWarnForIsolatedCARGOHome(t *testing.T) {
	home := stageHomeWithCargoSentinels(t)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "read": ["~/.cargo/bin"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	for _, path := range []string{
		"~/.cargo/config", "~/.cargo/config.toml",
		"~/.cargo/credentials", "~/.cargo/credentials.toml",
	} {
		if !strings.Contains(output, path) {
			t.Errorf("missing Cargo sentinel warning for %s: %s", path, output)
		}
	}
	if strings.Contains(output, "SENTINEL_CONTENT") {
		t.Fatal("doctor read Cargo sentinel content")
	}
}

func TestDoctorWholeHomeReadWarned(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile=default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// A whole-home Read grant covers ~/.cargo/config etc transitively.
	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "read": ["~"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if !strings.Contains(output, "Read access exposes host Cargo configuration and credentials") {
		t.Errorf("doctor should warn that whole-home Read covers ~/.cargo; got:\n%s", output)
	}
}

func TestDoctorParentPathHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// Grant Allow on $HOME (the parent) which transitively covers
	// ~/.cargo etc.
	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "allow": ["$HOME"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if !strings.Contains(output, "~/.cargo") && !strings.Contains(output, "$HOME") {
		t.Errorf("doctor should warn that $HOME Allow covers tool homes; got:\n%s", output)
	}
}

func TestDoctorNoFalseMatchForCargo2(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// ~/.cargo2 is NOT ~/.cargo — must not trigger the cargo warning.
	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "allow": ["~/.cargo2"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if strings.Contains(output, "~/.cargo2") && strings.Contains(strings.ToLower(output), "tool home") {
		t.Errorf("doctor falsely matched ~/.cargo2 as cargo; got:\n%s", output)
	}
}

func TestDoctorOpaqueExternalCommandSkipped(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	// A non-{{self}} sandbox run command is opaque — doctor can't
	// inspect it, so no warnings should be produced (and no crash).
	writeGlobalConfig(t, "ext-sandbox", []string{
		"ext-sandbox", "run",
		"--profile", "custom-sandbox",
		"--allow-file", "{{socket}}",
		"--read", "{{socket_dir}}",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// Doctor must not crash or try to introspect the launcher's internal
	// custom-sandbox profile.
	// No broad grants in the default.json so the built-in profile (always
	// present) does not produce tool-home warnings that would muddy the assertion.
	stageProfile(t, home, `{"meta": {"name": "default"}, "environment": {"allow_vars": ["HOME", "PATH"]}}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	// Doctor must not attempt to warn about custom-sandbox internals (opaque).
	if strings.Contains(output, "custom-sandbox") {
		t.Errorf("doctor mentioned the external launcher's internal custom-sandbox profile; got:\n%s", output)
	}
}

func TestDoctorRemovedProfileWarns(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	// A pre-removal global config still selects nono via default_profile.
	// Doctor cannot find the profile in the map anymore; it must surface
	// the removal hint instead of reporting nothing about the sandbox.
	dir := filepath.Join(home, ".config", "omac")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"),
		[]byte("sandbox:\n  default_profile: nono\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if !strings.Contains(output, `sandbox profile "nono" was removed`) || !strings.Contains(output, "--sandbox builtin") {
		t.Errorf("doctor must warn with the removal hint, got:\n%s", output)
	}
}

func TestDoctorNonRunBuiltinCommandSkipped(t *testing.T) {
	home := stageHomeWithCargoSentinels(t)
	workdir := t.TempDir()

	writeGlobalConfig(t, "builtin", []string{
		"{{self}}", "sandbox", "stage2",
	})

	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "allow": ["~/.cargo"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if strings.Contains(output, `[warn] sandbox profile "builtin"`) {
		t.Errorf("doctor warned for non-run built-in command; got:\n%s", output)
	}
}

func TestDoctorOmittedProfileInspectsDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	// Omitted --profile resolves to "default".
	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--allow-file", "{{socket}}",
		"--read", "{{socket_dir}}",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "allow": ["~/.cargo"]
	  }
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if !strings.Contains(output, "~/.cargo") {
		t.Errorf("doctor should inspect omitted --profile as default; got:\n%s", output)
	}
}

// TestDoctorEmptyAllowVarsWarned asserts doctor flags a native sandbox
// profile whose environment.allow_vars is empty: at launch the selected
// harness's auth vars are injected as --allow-env, flipping the empty
// (inherit-all) list into a restrictive allowlist that strips HOME/PATH and
// provider tokens. Advisory only — exit stays ExitOK.
func TestDoctorEmptyAllowVarsWarned(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	// No "environment" block → empty allow_vars (the legacy inherit-all shape).
	stageProfile(t, home, `{
	  "meta": {"name": "default"}
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK (advisory)", code)
	}
	if !strings.Contains(output, "allow_vars") {
		t.Errorf("doctor output missing empty allow_vars warning; got:\n%s", output)
	}
	if !strings.Contains(strings.ToLower(output), "impact") ||
		!strings.Contains(strings.ToLower(output), "remediation") {
		t.Errorf("doctor output missing impact/remediation; got:\n%s", output)
	}
	profilePath := filepath.Join(home, ".config", "omac", "sandbox-profiles", "default.json")
	for _, want := range []string{
		profilePath,
		"not updated by omac upgrades",
		"installer or original source",
		`["*"] is not recommended`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("doctor output missing %q; got:\n%s", want, output)
		}
	}
}

// TestDoctorNonEmptyAllowVarsNotWarned asserts the empty-allow_vars warning
// does NOT fire when the profile ships an explicit allowlist.
func TestDoctorNonEmptyAllowVarsNotWarned(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "environment": {"allow_vars": ["HOME", "PATH"]}
	}`)

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	_ = runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if strings.Contains(output, "empty environment.allow_vars") {
		t.Errorf("doctor warned on a profile with an explicit allowlist; got:\n%s", output)
	}
}

func TestDoctorExplicitProfilePathInspected(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	// Place the custom profile inside the trusted profile directory and
	// reference it by name from the global launcher config.
	profileDir := filepath.Join(home, ".config", "omac", "sandbox-profiles")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "custom.json"), []byte(`{
	  "meta": {"name": "custom"},
	  "filesystem": {"allow": ["~/go"]}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	writeGlobalConfig(t, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "custom",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK", code)
	}
	if !strings.Contains(output, "~/go") {
		t.Errorf("doctor should inspect named custom profile; got:\n%s", output)
	}
}

func TestDoctorExistingProfileUnchanged(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	profileJSON := `{
	  "meta": {"name": "default"},
	  "filesystem": {"allow": ["~/.cargo"]}
	}`
	stageProfile(t, home, profileJSON)

	env, _, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	_ = runDoctor([]string{}, env)
	drain()

	// The on-disk profile must be byte-identical after doctor runs.
	defaultPath := filepath.Join(home, ".config", "omac", "sandbox-profiles", "default.json")
	got, err := os.ReadFile(defaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != profileJSON {
		t.Errorf("doctor mutated the existing default profile:\nwant:\n%s\ngot:\n%s", profileJSON, got)
	}
	// And no default.json was scaffolded in a fresh home without one.
	freshHome := t.TempDir()
	t.Setenv("HOME", freshHome)
	env2, _, _, drain2 := newPipeEnv(t, "")
	env2.Workdir = workdir
	_ = runDoctor([]string{}, env2)
	drain2()
	if _, err := os.Stat(filepath.Join(freshHome, ".config", "omac", "sandbox-profiles", "default.json")); !os.IsNotExist(err) {
		t.Errorf("doctor scaffolded default.json in a fresh home; must not mutate")
	}
}

func TestDoctorWarningsExitCodeNeutral(t *testing.T) {
	home := stageHomeWithCargoSentinels(t)
	workdir := t.TempDir()

	writeWorkdirConfig(t, workdir, "builtin", []string{
		"{{self}}", "sandbox", "run",
		"--profile", "default",
		"--", "{{inner_cmd}}", "{{inner_args}}",
	})

	stageProfile(t, home, `{
	  "meta": {"name": "default"},
	  "filesystem": {
	    "allow": ["~/.cache", "~/.cargo", "~/.rustup", "~/go"]
	  }
	}`)

	env, _, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()

	if code != ExitOK {
		t.Errorf("doctor exit = %d with warnings; must remain ExitOK (advisory)", code)
	}
}

// stageProfile writes a sandbox profile to
// ~/.config/omac/sandbox-profiles/<name>.json in the current HOME.
func stageProfile(t *testing.T, home, jsonContent string) {
	t.Helper()
	dir := filepath.Join(home, ".config", "omac", "sandbox-profiles")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "default.json"), []byte(jsonContent), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestDoctorAgreesWithStartOnWorkdirScopedSecret is issue #174's Failure 3.
// doctor probed the keychain UNSCOPED (keychain.Has) while `omac start` probes
// it workdir-scoped with an unscoped fallback (keychain.GetWithFallback), so a
// secret stored only under the workdir scope made doctor report a missing
// required secret while start launched happily. Both now resolve through
// internal/skillstate, so they cannot disagree.
func TestDoctorAgreesWithStartOnWorkdirScopedSecret(t *testing.T) {
	isolateHome(t)
	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()

	stageSkillWithSecret(t, env.Workdir, "slack")
	if code := runRegister([]string{"slack", "--no-secrets"}, env); code != ExitOK {
		t.Fatalf("register exit=%d", code)
	}

	// Stored ONLY under the workdir scope — the case doctor used to miss.
	scope := keychain.WorkdirID(env.Workdir)
	if err := keychain.SetScoped(scope, "slack", "API_TOKEN", secrets.NewSecretString("v")); err != nil {
		t.Fatalf("SetScoped: %v", err)
	}

	runDoctor(nil, env)
	drain()
	if out := outBuf.String(); !strings.Contains(out, "missing_required_secrets=0") {
		t.Errorf("doctor should see the workdir-scoped secret start would use:\n%s", out)
	}

	// And the launch path agrees: eligibility is resolved by the same rule.
	cfg := skillstate.MergeConfig(&skillconfig.Store{}, &skillconfig.Store{})
	meta, _, err := loadRegisteredMeta(env, "slack")
	if err != nil {
		t.Fatalf("loadRegisteredMeta: %v", err)
	}
	eligible, err := skillEligibleForAutoRegister(env.Workdir, "slack", meta, cfg, false)
	if err != nil {
		t.Fatalf("skillEligibleForAutoRegister: %v", err)
	}
	if !eligible {
		t.Error("start's resolution should also find the workdir-scoped secret")
	}
}

// TestDoctorReportsMissingRequiredField: doctor said nothing about config
// fields at all, so a skill that `omac start` would refuse over a missing
// required field got a clean bill of health.
func TestDoctorReportsMissingRequiredField(t *testing.T) {
	isolateHome(t)
	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()

	dir := filepath.Join(env.Workdir, ".opencode", "skills", "probe")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	meta := "name: probe\n" +
		"sidecar:\n" +
		"  command: [\"true\"]\n" +
		"  config:\n" +
		"    - name: API_BASE\n" +
		"      required: true\n"
	if err := os.WriteFile(filepath.Join(dir, "omac.yaml"), []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runRegister([]string{"probe", "--no-secrets", "--no-fields"}, env); code != ExitOK {
		t.Fatalf("register exit=%d", code)
	}

	runDoctor(nil, env)
	drain()
	out := outBuf.String()
	if !strings.Contains(out, "missing_required_fields=1") {
		t.Errorf("doctor should count the missing required field:\n%s", out)
	}
	if !strings.Contains(out, "[warn]") {
		t.Errorf("a skill start would refuse must not read as ok:\n%s", out)
	}
}

// TestDoctorFailsWhenTheSandboxCannotStart: a sandbox that cannot start
// makes every `omac start` fail, so doctor must not report success.
func TestDoctorFailsWhenTheSandboxCannotStart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	orig := checkSandboxPlatform
	t.Cleanup(func() { checkSandboxPlatform = orig })
	checkSandboxPlatform = func() error { return errors.New("bwrap is installed but not functional") }

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDoctor([]string{}, env)
	drain()
	output := outBuf.String()

	if !strings.Contains(output, "[fail] built-in sandbox: bwrap is installed but not functional") {
		t.Fatalf("doctor output misses the sandbox failure; got:\n%s", output)
	}
	if code == ExitOK {
		t.Errorf("doctor exit = ExitOK, want a failure exit when the sandbox cannot start")
	}
}
