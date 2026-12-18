package cli

// Tests for the drift-detection helpers in start.go:
//   - autoDeregisterMissing: prunes registry entries whose skill dir
//     no longer exists, leaves the rest alone.
//   - findUnregisteredSkills: finds top-level dirs under
//     .opencode/skills/ that contain a omac.yaml but aren't registered.

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/registry"
)

// isolateHome points HOME, XDG_CONFIG_HOME and XDG_STATE_HOME at empty temp
// dirs so findUnregisteredSkills's user-global scan doesn't pick up real
// skills installed under the developer's actual ~/.config/opencode, and so
// commands that resolve the audit trail via XDG_STATE_HOME (see
// internal/audit.DefaultDir) don't read a real host-level audit.jsonl.
// XDG_RUNTIME_DIR is a short temp dir because the bridge socket lives beneath
// it on Linux and long test names would push the socket path past the kernel's
// Unix socket limit. All tests that don't deliberately stage user-global
// content should call this; otherwise their assertions become
// machine-dependent.
func isolateHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	// The config home stays at its default place below HOME, so a test that
	// stages omac config under ~/.config/omac stages it where omac reads it.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	runtimeDir, err := os.MkdirTemp("/tmp", "omac-runtime-")
	if err != nil {
		t.Fatalf("MkdirTemp for XDG_RUNTIME_DIR: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
}

// stageWorkdir creates a workdir layout suitable for the drift
// helpers: .opencode/ exists, with optional skill directories under
// .opencode/skills/<name>/ each containing a omac.yaml.
func stageWorkdir(t *testing.T, skills ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range skills {
		skillDir := filepath.Join(dir, ".opencode", "skills", name)
		if err := os.MkdirAll(skillDir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", skillDir, err)
		}
		if err := os.WriteFile(filepath.Join(skillDir, "omac.yaml"), []byte("name: "+name+"\n"), 0o644); err != nil {
			t.Fatalf("write omac.yaml: %v", err)
		}
	}
	return dir
}

// stageUserGlobalSkill creates a user-global skill source under
// $XDG_CONFIG_HOME/opencode/skills/<name>/omac.yaml (falling back to
// $HOME/.config when XDG_CONFIG_HOME is unset). Callers must have
// already pointed HOME / XDG_CONFIG_HOME at a temp dir.
func stageUserGlobalSkill(t *testing.T, name string) string {
	t.Helper()
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		base = filepath.Join(os.Getenv("HOME"), ".config")
	}
	skillDir := filepath.Join(base, "opencode", "skills", name)
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("MkdirAll %s: %v", skillDir, err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "omac.yaml"), []byte("name: "+name+"\n"), 0o644); err != nil {
		t.Fatalf("write omac.yaml: %v", err)
	}
	return skillDir
}

func makeEnv(workdir string) *Env {
	null, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	return &Env{
		Workdir: workdir,
		Stdout:  null,
		Stderr:  null,
		Stdin:   null,
		Version: "test",
	}
}

func TestAutoDeregisterMissing_DeletesGoneSkills(t *testing.T) {
	dir := stageWorkdir(t, "alpha") // alpha exists on disk; bravo doesn't
	reg := &registry.Registry{Registered: []registry.Entry{
		{Name: "alpha", SkillDir: ".opencode/skills/alpha"},
		{Name: "bravo", SkillDir: ".opencode/skills/bravo"}, // never created
	}}
	if err := registry.Save(dir, reg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	pruned, err := autoDeregisterMissing(makeEnv(dir), reg, false, everySkill)
	if err != nil {
		t.Fatalf("autoDeregisterMissing: %v", err)
	}
	if len(pruned) != 1 || pruned[0].Name != "bravo" {
		t.Errorf("pruned = %+v, want only bravo", pruned)
	}

	// Caller's view must be updated: only alpha remains.
	if len(reg.Registered) != 1 || reg.Registered[0].Name != "alpha" {
		t.Errorf("in-memory reg after prune = %+v, want only alpha", reg.Registered)
	}
	// Persisted registry must agree.
	persisted, err := registry.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(persisted.Registered) != 1 || persisted.Registered[0].Name != "alpha" {
		t.Errorf("persisted reg after prune = %+v, want only alpha", persisted.Registered)
	}
}

func TestAutoDeregisterMissing_NoOpWhenAllPresent(t *testing.T) {
	dir := stageWorkdir(t, "alpha", "bravo")
	reg := &registry.Registry{Registered: []registry.Entry{
		{Name: "alpha", SkillDir: ".opencode/skills/alpha"},
		{Name: "bravo", SkillDir: ".opencode/skills/bravo"},
	}}
	pruned, err := autoDeregisterMissing(makeEnv(dir), reg, false, everySkill)
	if err != nil {
		t.Fatalf("autoDeregisterMissing: %v", err)
	}
	if len(pruned) != 0 {
		t.Errorf("pruned = %v, want []", pruned)
	}
	if len(reg.Registered) != 2 {
		t.Errorf("reg should still have both skills, got %+v", reg.Registered)
	}
}

func TestAutoDeregisterMissing_EmptyRegistry(t *testing.T) {
	dir := stageWorkdir(t)
	reg := &registry.Registry{}
	pruned, err := autoDeregisterMissing(makeEnv(dir), reg, false, everySkill)
	if err != nil {
		t.Fatalf("autoDeregisterMissing: %v", err)
	}
	if pruned != nil {
		t.Errorf("pruned = %v, want nil", pruned)
	}
}

func TestFindUnregisteredSkills_FindsNew(t *testing.T) {
	isolateHome(t)
	dir := stageWorkdir(t, "alpha", "bravo", "charlie")
	reg := &registry.Registry{Registered: []registry.Entry{
		{Name: "alpha"}, // bravo and charlie are unregistered
	}}
	got, err := findUnregisteredSkills(dir, config.DefaultHarness(), reg)
	if err != nil {
		t.Fatalf("findUnregisteredSkills: %v", err)
	}
	want := []string{"bravo", "charlie"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findUnregisteredSkills = %v, want %v", got, want)
	}
}

func TestFindUnregisteredSkills_AllRegistered(t *testing.T) {
	isolateHome(t)
	dir := stageWorkdir(t, "alpha", "bravo")
	reg := &registry.Registry{Registered: []registry.Entry{
		{Name: "alpha"},
		{Name: "bravo"},
	}}
	got, err := findUnregisteredSkills(dir, config.DefaultHarness(), reg)
	if err != nil {
		t.Fatalf("findUnregisteredSkills: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("findUnregisteredSkills = %v, want []", got)
	}
}

func TestFindUnregisteredSkills_SkipsDirsWithoutMetaYaml(t *testing.T) {
	isolateHome(t)
	dir := stageWorkdir(t, "alpha")
	// Stage a directory under skills/ but without a omac.yaml. It's
	// an incidental subdirectory (e.g. _template/), not a real skill,
	// so the helper must NOT flag it as unregistered.
	if err := os.MkdirAll(filepath.Join(dir, ".opencode", "skills", "_template"), 0o755); err != nil {
		t.Fatal(err)
	}
	reg := &registry.Registry{Registered: []registry.Entry{{Name: "alpha"}}}
	got, err := findUnregisteredSkills(dir, config.DefaultHarness(), reg)
	if err != nil {
		t.Fatalf("findUnregisteredSkills: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("findUnregisteredSkills = %v, want [] (template dir lacks omac.yaml)", got)
	}
}

func TestFindUnregisteredSkills_NoSkillsDir(t *testing.T) {
	// Workdir without an .opencode/skills/ at all should yield nil
	// (no error). This is the fresh-clone case before any skill has
	// been installed.
	isolateHome(t)
	dir := t.TempDir()
	got, err := findUnregisteredSkills(dir, config.DefaultHarness(), &registry.Registry{})
	if err != nil {
		t.Fatalf("findUnregisteredSkills: %v", err)
	}
	if got != nil {
		t.Errorf("findUnregisteredSkills with no skills dir = %v, want nil", got)
	}
}

// TestFindUnregisteredSkills_SeesUserGlobal proves that an
// unregistered skill in the user-global layer is surfaced exactly
// like an unregistered workdir-local one. The user must explicitly
// `omac register` it before `omac start` is willing to proceed.
func TestFindUnregisteredSkills_SeesUserGlobal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	wd := stageWorkdir(t, "alpha") // alpha registered below
	globalRoot := filepath.Join(home, ".config", "opencode", "skills")
	if err := os.MkdirAll(filepath.Join(globalRoot, "bravo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(globalRoot, "bravo", "omac.yaml"), []byte("name: bravo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := &registry.Registry{Registered: []registry.Entry{{Name: "alpha"}}}
	got, err := findUnregisteredSkills(wd, config.DefaultHarness(), reg)
	if err != nil {
		t.Fatalf("findUnregisteredSkills: %v", err)
	}
	want := []string{"bravo"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findUnregisteredSkills = %v, want %v", got, want)
	}
}

// TestFindUnregisteredSkills_WorkdirHidesUserGlobalDup proves that
// when the same skill name exists in both layers, the workdir version
// shadows the user-global one. Dedup happens inside skillsource.
func TestFindUnregisteredSkills_WorkdirHidesUserGlobalDup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	// Workdir-local 'shared' is registered; user-global 'shared' should
	// be hidden by workdir precedence and must NOT appear as
	// unregistered (it's the same logical skill).
	wd := stageWorkdir(t, "shared")
	globalRoot := filepath.Join(home, ".config", "opencode", "skills", "shared")
	if err := os.MkdirAll(globalRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(globalRoot, "omac.yaml"), []byte("name: shared\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := &registry.Registry{Registered: []registry.Entry{{Name: "shared"}}}
	got, err := findUnregisteredSkills(wd, config.DefaultHarness(), reg)
	if err != nil {
		t.Fatalf("findUnregisteredSkills: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("user-global dup should be hidden by workdir; got %v", got)
	}
}

// The same skill name can be registered once per harness. When only one of
// those folders is gone, the prune must remove that entry and keep the live
// one, not the first entry of that name.
func TestAutoDeregisterMissing_KeepsLiveEntryOfOtherHarness(t *testing.T) {
	isolateHome(t)
	live := filepath.Join(t.TempDir(), "dup")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "omac.yaml"), []byte("name: dup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "dup", Harness: "claude-code", SkillDir: live},
		{Name: "dup", Harness: "opencode", SkillDir: filepath.Join(t.TempDir(), "gone")},
	}}
	if err := registry.SaveGlobal(reg); err != nil {
		t.Fatal(err)
	}

	if _, err := autoDeregisterMissing(makeEnv(t.TempDir()), reg, true, everySkill); err != nil {
		t.Fatalf("autoDeregisterMissing: %v", err)
	}
	persisted, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.Registered) != 1 || persisted.Registered[0].Harness != "claude-code" {
		t.Errorf("persisted registry = %+v, want only the live claude-code entry", persisted.Registered)
	}
}

// A skill folder omac cannot check is not deleted: the prune keeps it without
// an error, so the skill checks report it and --skip-unregistered can skip it.
// A file where the folder should be gives such an error for root as well.
func TestAutoDeregisterMissing_KeepsSkillThatCannotBeChecked(t *testing.T) {
	dir := stageWorkdir(t)
	if err := os.MkdirAll(filepath.Join(dir, ".opencode", "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".opencode", "skills", "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	reg := &registry.Registry{Registered: []registry.Entry{{Name: "file", SkillDir: ".opencode/skills/file"}}}

	pruned, err := autoDeregisterMissing(makeEnv(dir), reg, false, everySkill)
	if err != nil || len(pruned) != 0 {
		t.Errorf("pruned = %+v, err = %v; want the entry kept without an error", pruned, err)
	}
}

// The prune decides on the registry as reloaded under the lock. Here a
// parallel `omac register` has moved the skill to a folder that exists after
// the caller loaded its copy: nothing is removed and nothing is reported.
func TestAutoDeregisterMissing_DecidesOnReloadedRegistry(t *testing.T) {
	isolateHome(t)
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.MkdirAll(moved, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moved, "omac.yaml"), []byte("name: skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "skill", Harness: "opencode", SkillDir: moved},
	}}); err != nil {
		t.Fatal(err)
	}
	stale := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "skill", Harness: "opencode", SkillDir: filepath.Join(t.TempDir(), "old")},
	}}

	removed, err := autoDeregisterMissing(makeEnv(t.TempDir()), stale, true, everySkill)
	if err != nil || len(removed) != 0 {
		t.Errorf("removed = %+v, err = %v; want nothing removed", removed, err)
	}
	persisted, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.Registered) != 1 || persisted.Registered[0].SkillDir != moved {
		t.Errorf("persisted registry = %+v, want the moved entry kept", persisted.Registered)
	}
	if len(stale.Registered) != 1 || stale.Registered[0].SkillDir != moved {
		t.Errorf("caller's registry = %+v, want it updated to the saved one", stale.Registered)
	}
}

// omac start removes the registrations of deleted workdir-local and
// user-global skills and starts.
func TestStartDeregistersVanishedSkills(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	if err := registry.Save(wd, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "local", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "local")},
	}}); err != nil {
		t.Fatal(err)
	}
	globalDir := filepath.Join(t.TempDir(), "global")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "global", Harness: "opencode", SkillDir: globalDir},
	}}); err != nil {
		t.Fatal(err)
	}

	code, out, _ := launchSkills(t, wd)
	if code != ExitOK {
		t.Fatalf("exit = %d, want ExitOK\n%s", code, out)
	}
	assertContains(t, out,
		"local: "+filepath.Join(wd, ".opencode", "skills", "local", "omac.yaml")+" not found; registration removed",
		"global: "+filepath.Join(globalDir, "omac.yaml")+" not found; registration removed")
	workdirReg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	globalReg, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if len(workdirReg.Registered)+len(globalReg.Registered) != 0 {
		t.Errorf("registrations left: workdir %+v, global %+v", workdirReg.Registered, globalReg.Registered)
	}
}

// A launch removes only the registrations its harness can load. When Claude
// Code starts, its own deleted skill goes and the deleted OpenCode skills stay
// registered: next to it in the project's registry, and alone in the
// user-global one.
func TestStartKeepsVanishedSkillOfOtherHarness(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	if err := registry.Save(wd, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "local", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "local")},
		{Name: "mine", Harness: "claude-code", SkillDir: filepath.Join(".claude", "skills", "mine")},
	}}); err != nil {
		t.Fatal(err)
	}
	globalDir := stageUserGlobalSkill(t, "global")
	if err := os.RemoveAll(globalDir); err != nil {
		t.Fatal(err)
	}
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "global", Harness: "opencode", SkillDir: globalDir},
	}}); err != nil {
		t.Fatal(err)
	}

	code, out, _ := launchSkills(t, wd, "claude")
	if code != ExitOK {
		t.Fatalf("exit = %d, want ExitOK\n%s", code, out)
	}
	assertContains(t, out, "mine: "+filepath.Join(wd, ".claude", "skills", "mine", "omac.yaml")+" not found; registration removed")
	if n := strings.Count(out, "registration removed"); n != 1 {
		t.Errorf("%d registrations reported as removed, want only the Claude Code one:\n%s", n, out)
	}
	workdirReg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	globalReg, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if len(workdirReg.Registered) != 1 || workdirReg.Registered[0].Name != "local" ||
		len(globalReg.Registered) != 1 || globalReg.Registered[0].Name != "global" {
		t.Errorf("registrations after start: workdir %+v, global %+v; want only the two OpenCode entries kept",
			workdirReg.Registered, globalReg.Registered)
	}
}

// When the registry cannot be rewritten, the launch stops with an error that
// names the registry layer.
func TestDeregisterVanishedReportsRegistryError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		global bool
		want   string
	}{
		{"workdir", false, "omac start: auto-deregister: "},
		{"global", true, "omac start: auto-deregister (global): "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			wd := t.TempDir()
			path := registry.Path(wd)
			if tc.global {
				path = filepath.Join(registry.GlobalDir(), filepath.Base(path))
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
				t.Fatal(err)
			}
			loadedEarlier := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
				{Name: "gone", Harness: "opencode", SkillDir: filepath.Join(t.TempDir(), "gone")},
			}}

			env, read := captureEnv(t, wd)
			if deregisterVanished(env, "omac start", loadedEarlier, tc.global, config.DefaultHarness()) {
				t.Error("deregisterVanished reported success with an unreadable registry")
			}
			if _, errOut := read(); !strings.Contains(errOut, tc.want) {
				t.Errorf("stderr = %q, want it to contain %q", errOut, tc.want)
			}
		})
	}
}
