package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/registry"
)

// captureEnv returns an Env whose Stdout/Stderr are temp files plus a
// reader for their contents.
func captureEnv(t *testing.T, workdir string) (*Env, func() (string, string)) {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	errf, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	null, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	env := &Env{Workdir: workdir, Stdout: out, Stderr: errf, Stdin: null, Version: "test"}
	read := func() (string, string) {
		ob, _ := os.ReadFile(out.Name())
		eb, _ := os.ReadFile(errf.Name())
		return string(ob), string(eb)
	}
	return env, read
}

// stageRegisteredSkill creates a workdir skill dir with omac.yaml and a
// registry entry for it.
func stageRegisteredSkill(t *testing.T, workdir, name string) {
	t.Helper()
	skillDir := filepath.Join(workdir, ".opencode", "skills", name)
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	meta := "name: " + name + "\ntype: skill\nversion: 0.1.0\ndescription: d\n" +
		"sidecar:\n  command: [\"python3\", \"s.py\"]\n  mount: " + name + "\n  health: {path: /status}\n  protocols: [\"http\"]\n"
	if err := os.WriteFile(filepath.Join(skillDir, "omac.yaml"), []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join(".opencode", "skills", name)
	reg, err := registry.Load(workdir)
	if err != nil {
		t.Fatal(err)
	}
	reg.Upsert(registry.Entry{Name: name, SkillDir: rel, BundleHash: "x"})
	if err := registry.Save(workdir, reg); err != nil {
		t.Fatal(err)
	}
}

func TestListHidesStaleSkill(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	stageRegisteredSkill(t, wd, "demo")

	// Sanity: it lists while present.
	env, read := captureEnv(t, wd)
	if code := runList(nil, env); code != ExitOK {
		t.Fatalf("list code = %d", code)
	}
	if out, _ := read(); !strings.Contains(out, "demo") {
		t.Fatalf("live skill not listed: %q", out)
	}

	// Delete the skill directory; the registry entry survives.
	if err := os.RemoveAll(filepath.Join(wd, ".opencode", "skills", "demo")); err != nil {
		t.Fatal(err)
	}

	env, read = captureEnv(t, wd)
	if code := runList(nil, env); code != ExitOK {
		t.Fatalf("list code = %d", code)
	}
	out, errOut := read()
	// The deleted skill must NOT appear as a live row...
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "demo") {
			t.Errorf("stale skill listed as live: %q", line)
		}
	}
	// ...but the user is told it's a stale registration and how to remove it.
	if !strings.Contains(errOut, "stale registration") || !strings.Contains(errOut, "omac deregister demo") {
		t.Errorf("stale notice missing: %q", errOut)
	}
}

func TestListAllShowsStale(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	stageRegisteredSkill(t, wd, "demo")
	if err := os.RemoveAll(filepath.Join(wd, ".opencode", "skills", "demo")); err != nil {
		t.Fatal(err)
	}
	env, read := captureEnv(t, wd)
	if code := runList([]string{"--all"}, env); code != ExitOK {
		t.Fatalf("list --all code = %d", code)
	}
	out, _ := read()
	if !strings.Contains(out, "demo") || !strings.Contains(out, "stale") {
		t.Errorf("--all should show the stale row: %q", out)
	}
}

func TestDeregisterPruneRemovesStale(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	stageRegisteredSkill(t, wd, "live")
	stageRegisteredSkill(t, wd, "dead")
	stageRegisteredSkill(t, wd, "file")
	if err := os.RemoveAll(filepath.Join(wd, ".opencode", "skills", "dead")); err != nil {
		t.Fatal(err)
	}
	// A file where the folder should be cannot be checked: it is not gone,
	// and it must not stop the prune of the others.
	fileSkill := filepath.Join(wd, ".opencode", "skills", "file")
	if err := os.RemoveAll(fileSkill); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileSkill, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	env, read := captureEnv(t, wd)
	if code := runDeregister([]string{"--prune"}, env); code != ExitOK {
		t.Fatalf("prune code = %d", code)
	}
	out, _ := read()
	if !strings.Contains(out, "pruned stale registration dead (workdir, was "+filepath.Join(wd, ".opencode", "skills", "dead")+")") {
		t.Errorf("prune output = %q", out)
	}
	if !strings.Contains(out, "[warn] could not check registration file (workdir): ") {
		t.Errorf("prune kept an entry it could not check without saying so: %q", out)
	}

	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	if _, idx := reg.Find("dead"); idx != -1 {
		t.Error("dead entry survived prune")
	}
	if _, idx := reg.Find("live"); idx == -1 {
		t.Error("live entry was wrongly pruned")
	}
	if _, idx := reg.Find("file"); idx == -1 {
		t.Error("an entry that cannot be checked was pruned")
	}
}

// stageUnregisteredSkill creates a workdir skill dir with omac.yaml but
// NO registry entry (the discovered-but-unregistered case).
func stageUnregisteredSkill(t *testing.T, workdir, name string) string {
	t.Helper()
	skillDir := filepath.Join(workdir, ".opencode", "skills", name)
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	meta := "name: " + name + "\ntype: skill\nversion: 0.1.0\ndescription: d\n" +
		"sidecar:\n  command: [\"python3\", \"s.py\"]\n  mount: " + name + "\n  health: {path: /status}\n  protocols: [\"http\"]\n"
	if err := os.WriteFile(filepath.Join(skillDir, "omac.yaml"), []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	return skillDir
}

func TestDeregisterDeletesUnregisteredOnDiskSkill(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	dir := stageUnregisteredSkill(t, wd, "apple-calendar")

	// --yes so the deletion runs without an interactive prompt.
	env, read := captureEnv(t, wd)
	if code := runDeregister([]string{"--yes", "apple-calendar"}, env); code != ExitOK {
		t.Fatalf("deregister code = %d", code)
	}
	out, _ := read()
	if !strings.Contains(out, "deleted unregistered skill apple-calendar") {
		t.Errorf("output = %q", out)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("source dir should be gone, stat err = %v", err)
	}
}

func TestDeregisterKeepsRegisteredSkillFiles(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	stageRegisteredSkill(t, wd, "keepme")
	dir := filepath.Join(wd, ".opencode", "skills", "keepme")

	env, read := captureEnv(t, wd)
	if code := runDeregister([]string{"keepme"}, env); code != ExitOK {
		t.Fatalf("deregister code = %d", code)
	}
	out, _ := read()
	if !strings.Contains(out, "deregistered keepme") {
		t.Errorf("output = %q", out)
	}
	// A registered skill is removed from the registry only; its files
	// must survive (deleting source is reserved for unregistered ones).
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("registered skill's files must be kept, stat err = %v", err)
	}
}

func TestDeregisterUnknownSkillNoop(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	env, read := captureEnv(t, wd)
	if code := runDeregister([]string{"--yes", "ghost"}, env); code != ExitOK {
		t.Fatalf("deregister code = %d", code)
	}
	out, _ := read()
	if !strings.Contains(out, "was not registered and no skill of that name was found") {
		t.Errorf("output = %q", out)
	}
}

func TestDeregisterGlobalRemovesStaleGlobalEntry(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()

	// Stage a stale GLOBAL entry pointing at a nonexistent absolute dir.
	if err := registry.WithGlobalLock(func() error {
		g := &registry.Registry{Version: registry.SchemaVersion}
		g.Upsert(registry.Entry{Name: "ghost", SkillDir: filepath.Join(t.TempDir(), "gone"), BundleHash: "x"})
		return registry.SaveGlobal(g)
	}); err != nil {
		t.Fatal(err)
	}

	// It must not appear as a live skill, but must be flagged stale.
	env, read := captureEnv(t, wd)
	runList(nil, env)
	_, errOut := read()
	if !strings.Contains(errOut, "ghost") || !strings.Contains(errOut, "omac deregister ghost --global") {
		t.Errorf("stale global notice missing: %q", errOut)
	}

	// --global removes it.
	env, read = captureEnv(t, wd)
	if code := runDeregister([]string{"--global", "ghost"}, env); code != ExitOK {
		t.Fatalf("deregister --global code = %d", code)
	}
	if out, _ := read(); !strings.Contains(out, "deregistered ghost") {
		t.Errorf("deregister output = %q", out)
	}
	g, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if _, idx := g.Find("ghost"); idx != -1 {
		t.Error("ghost survived deregister --global")
	}
}

// Without anything to remove, an entry that could not be checked must not be
// summed up as "no stale registrations".
func TestDeregisterPruneDoesNotCallAnUncheckableEntryClean(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	stageRegisteredSkill(t, wd, "file")
	fileSkill := filepath.Join(wd, ".opencode", "skills", "file")
	if err := os.RemoveAll(fileSkill); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileSkill, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	env, read := captureEnv(t, wd)
	if code := runDeregister([]string{"--prune"}, env); code != ExitOK {
		t.Fatalf("prune code = %d", code)
	}
	out, _ := read()
	if !strings.Contains(out, "[warn] could not check registration file (workdir): ") || strings.Contains(out, "[noop]") {
		t.Errorf("prune output = %q, want the warning and no [noop]", out)
	}
	if !strings.Contains(out, "; kept it. To remove it anyway: omac deregister file\n") {
		t.Errorf("prune output = %q, want the warning to name a way out", out)
	}
}

func TestDeregisterPruneRemovesStaleGlobalEntry(t *testing.T) {
	isolateHome(t)
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "ghost", Harness: "opencode", SkillDir: filepath.Join(t.TempDir(), "gone")},
	}}); err != nil {
		t.Fatal(err)
	}

	env, read := captureEnv(t, t.TempDir())
	if code := runDeregister([]string{"--prune"}, env); code != ExitOK {
		t.Fatalf("prune code = %d", code)
	}
	if out, _ := read(); !strings.Contains(out, "pruned stale registration ghost (global, was ") {
		t.Errorf("prune output = %q", out)
	}
	g, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Registered) != 0 {
		t.Errorf("global registry after prune = %+v, want it empty", g.Registered)
	}
}

// Unlike a launch, --prune is not limited to one harness: it also removes the
// deleted skill of a harness that is not the default one.
func TestDeregisterPruneRemovesDeletedSkillOfAnyHarness(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	if err := registry.Save(wd, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "mine", Harness: "claude-code", SkillDir: filepath.Join(".claude", "skills", "mine")},
	}}); err != nil {
		t.Fatal(err)
	}

	env, _ := captureEnv(t, wd)
	if code := runDeregister([]string{"--prune"}, env); code != ExitOK {
		t.Fatalf("prune code = %d", code)
	}
	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Registered) != 0 {
		t.Errorf("registry after --prune = %+v, want it empty", reg.Registered)
	}
}

// A project registration that points outside the project is still removed
// from the project's registry: the commands `omac list` and `--prune` print for
// it must not select the user-global one. "file" has a file where its folder
// should be, so `omac list` calls its omac.yaml unusable and --prune keeps it.
func TestDeregisterHintsStayInTheRegistryOfTheEntry(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := registry.Save(wd, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "deleted", Harness: "opencode", SkillDir: filepath.Join(outside, "deleted")},
		{Name: "file", Harness: "opencode", SkillDir: filepath.Join(outside, "file")},
	}}); err != nil {
		t.Fatal(err)
	}

	env, read := captureEnv(t, wd)
	runList(nil, env)
	_, errOut := read()
	assertContains(t, errOut,
		"remove with: omac deregister deleted --harness opencode\n",
		"or remove with: omac deregister file --harness opencode\n")

	env, read = captureEnv(t, wd)
	runDeregister([]string{"--prune"}, env)
	out, _ := read()
	assertContains(t, out, "To remove it anyway: omac deregister file --harness opencode\n")
}

// With one skill name registered for two harnesses and one copy deleted, the
// command `omac list` prints removes the deleted copy, not the live one.
func TestListDeregisterHintKeepsOtherHarnessCopy(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	live := filepath.Join(wd, ".claude", "skills", "dup")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSidecarManifest(t, live, "dup")
	if err := registry.Save(wd, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "dup", Harness: "claude-code", SkillDir: filepath.Join(".claude", "skills", "dup")},
		{Name: "dup", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "dup")},
	}}); err != nil {
		t.Fatal(err)
	}

	env, read := captureEnv(t, wd)
	runList(nil, env)
	_, errOut := read()
	hint := deregisterHint(t, errOut, "remove with: ")
	if hint != "dup --harness opencode" {
		t.Errorf("hint = omac deregister %s, want omac deregister dup --harness opencode", hint)
	}

	env, _ = captureEnv(t, wd)
	if code := runDeregister(strings.Fields(hint), env); code != ExitOK {
		t.Fatalf("omac deregister %s: exit = %d", hint, code)
	}
	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Registered) != 1 || reg.Registered[0].Harness != "claude-code" {
		t.Errorf("after omac deregister %s, registry = %+v, want only the live claude-code entry", hint, reg.Registered)
	}
}

// A deleted user-global copy behind a live copy of the same name is listed as
// stale, although the table shows only the live one.
func TestListReportsStaleSkillBehindLiveCopyOfSameName(t *testing.T) {
	isolateHome(t)
	configHome := os.Getenv("XDG_CONFIG_HOME")
	live := filepath.Join(configHome, "claude", "skills", "dup")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSidecarManifest(t, live, "dup")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "dup", Harness: "claude-code", SkillDir: live},
		{Name: "dup", Harness: "opencode", SkillDir: filepath.Join(configHome, "opencode", "skills", "dup")},
	}}); err != nil {
		t.Fatal(err)
	}

	env, read := captureEnv(t, t.TempDir())
	runList(nil, env)
	_, errOut := read()
	if hint := deregisterHint(t, errOut, "remove with: "); hint != "dup --harness opencode --global" {
		t.Errorf("hint = omac deregister %s, want omac deregister dup --harness opencode --global", hint)
	}
}

// A skill whose omac.yaml is present but broken is not stale: `omac deregister
// --prune` keeps it, so `omac list` must not call it deleted or point there.
func TestListDoesNotCallABrokenManifestStale(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	stageRegisteredSkill(t, wd, "broken")
	manifest := filepath.Join(wd, ".opencode", "skills", "broken", "omac.yaml")
	if err := os.WriteFile(manifest, []byte("name: broken\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env, read := captureEnv(t, wd)
	if code := runList(nil, env); code != ExitOK {
		t.Fatalf("list code = %d", code)
	}
	out, errOut := read()
	for _, unwanted := range []string{"stale", "no longer exists", "--prune"} {
		if strings.Contains(out+errOut, unwanted) {
			t.Errorf("list output contains %q for a skill whose folder exists:\n%s%s", unwanted, out, errOut)
		}
	}
	for _, want := range []string{
		"broken (workdir, " + filepath.Dir(manifest) + ") — omac.yaml no longer has a sidecar block",
		"fix the file, then run: omac register broken --force",
		"or remove with: omac deregister broken",
	} {
		if !strings.Contains(errOut, want) {
			t.Errorf("list stderr lacks %q:\n%s", want, errOut)
		}
	}

	env, _ = captureEnv(t, wd)
	if code := runDeregister([]string{"--prune"}, env); code != ExitOK {
		t.Fatalf("prune code = %d", code)
	}
	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	if _, idx := reg.Find("broken"); idx == -1 {
		t.Error("--prune removed a skill whose folder exists")
	}
}

// With --all the table shows a registration with a broken omac.yaml, so the
// notice below it must not claim that it is left out.
func TestListAllShowsBrokenManifestWithoutCallingItUnlisted(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	stageRegisteredSkill(t, wd, "broken")
	manifest := filepath.Join(wd, ".opencode", "skills", "broken", "omac.yaml")
	if err := os.WriteFile(manifest, []byte("name: broken\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env, read := captureEnv(t, wd)
	if code := runList([]string{"--all"}, env); code != ExitOK {
		t.Fatalf("list --all code = %d", code)
	}
	out, errOut := read()
	if !strings.Contains(out, "(broken: omac.yaml cannot be used)") {
		t.Errorf("--all does not show the broken registration in the table:\n%s", out)
	}
	if strings.Contains(errOut, "not listed") || !strings.Contains(errOut, "fix the file, then run: omac register broken --force") {
		t.Errorf("list --all stderr = %q, want the fix without a claim that the skill is not listed", errOut)
	}
}
