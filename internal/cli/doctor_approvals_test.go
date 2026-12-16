package cli

// Issue #514: `omac doctor` lists the registered skills whose sidecar the
// spawn gate would refuse, with the command that fixes each, so a user who
// just upgraded can see the one-time rebuild without launching a session.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/registry"
	"github.com/TNG/oh-my-agentic-coder/internal/skilltrust"
)

// writeSidecarManifest replaces stageWorkdir's bare omac.yaml with one that
// declares a sidecar running command, by default `python3 sidecar.py`, so a
// skill is not refused as broken before the spawn-gate check is reached.
func writeSidecarManifest(t *testing.T, dir, name string, command ...string) {
	t.Helper()
	if len(command) == 0 {
		command = []string{"python3", "sidecar.py"}
	}
	quoted := make([]string, len(command))
	for i, arg := range command {
		quoted[i] = strconv.Quote(arg)
	}
	manifest := fmt.Sprintf("name: %s\ntype: skill\nsidecar:\n  command: [%s]\n  mount: %s\n",
		name, strings.Join(quoted, ", "), name)
	if err := os.WriteFile(filepath.Join(dir, "omac.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorReportsSpawnGateRefusals(t *testing.T) {
	isolateHome(t)
	workdir := stageWorkdir(t, "fine", "stale", "fresh")
	dir := func(name string) string { return filepath.Join(workdir, ".opencode", "skills", name) }
	for _, name := range []string{"fine", "stale", "fresh"} {
		writeSidecarManifest(t, dir(name), name)
	}
	h := bundleHashOf(t, dir("fine"))
	if err := skilltrust.Approve("fine", h, dir("fine")); err != nil {
		t.Fatal(err)
	}
	stageLegacySnapshot(t, "stale", dir("stale"))
	reg := &registry.Registry{Version: registry.SchemaVersion}
	for _, name := range []string{"fine", "stale", "fresh"} {
		reg.Registered = append(reg.Registered, registry.Entry{
			Name: name, Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", name)})
	}
	if err := registry.Save(workdir, reg); err != nil {
		t.Fatal(err)
	}

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	out := outBuf.String()

	if code != ExitOK {
		t.Errorf("doctor exit = %d, want ExitOK (refusals are warnings)", code)
	}
	for _, want := range []string{
		"[warn] skill snapshots: 1 skill(s) — registered before " + skilltrust.SnapshotPolicySince + ", snapshot must be rebuilt once for the new store format. Run each command from a host terminal (see https://tng.github.io/oh-my-agentic-coder/troubleshooting#upgrading):",
		"  [warn] stale                omac register stale --harness opencode",
		"[warn] skill registrations: 1 skill(s) — current version not approved (new skill, or changed since it was registered). Run each command from a host terminal:",
		"  [warn] fresh                omac register fresh --harness opencode",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "omac register fine") {
		t.Errorf("an approved skill with a current snapshot must not be listed:\n%s", out)
	}
}

func TestDoctorSpawnGateAllClear(t *testing.T) {
	isolateHome(t)
	workdir := stageWorkdir(t, "fine")
	d := filepath.Join(workdir, ".opencode", "skills", "fine")
	writeSidecarManifest(t, d, "fine")
	if err := skilltrust.Approve("fine", bundleHashOf(t, d), d); err != nil {
		t.Fatal(err)
	}
	// A registered skill whose folder is gone is not counted as approved.
	reg := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "fine", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "fine")},
		{Name: "deleted", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "deleted")}}}
	if err := registry.Save(workdir, reg); err != nil {
		t.Fatal(err)
	}
	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	_ = runDoctor([]string{}, env)
	drain()
	if out := outBuf.String(); !strings.Contains(out, "[ok] skill approvals: 1 skill(s) approved with a current snapshot") {
		t.Errorf("doctor output missing the all-clear line:\n%s", out)
	}
}

func TestDoctorSpawnGateSilentWithoutSkills(t *testing.T) {
	isolateHome(t)
	workdir := t.TempDir()
	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	_ = runDoctor([]string{}, env)
	drain()
	if out := outBuf.String(); strings.Contains(out, "skill approvals") {
		t.Errorf("doctor claimed an approval check with no skills registered:\n%s", out)
	}
}

// TestDoctorReportsMissingSnapshotAndUncheckable: the two remaining
// classes. A deleted snapshot gets the rebuild command; a skill whose
// directory cannot be hashed is listed without any `omac register`, because
// re-registering cannot help there.
func TestDoctorReportsMissingSnapshotAndUncheckable(t *testing.T) {
	isolateHome(t)
	workdir := stageWorkdir(t, "gone")
	// An omac.yaml that is a symlink cannot be hashed for approval, for root
	// as well; file permissions would not stop root from reading.
	symlinked := filepath.Join(workdir, ".opencode", "skills", "symlinked")
	manifestDir := t.TempDir()
	writeSidecarManifest(t, manifestDir, "symlinked")
	if err := os.MkdirAll(symlinked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(manifestDir, "omac.yaml"), filepath.Join(symlinked, "omac.yaml")); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(workdir, ".opencode", "skills", "gone")
	writeSidecarManifest(t, gone, "gone")
	h := bundleHashOf(t, gone)
	if err := skilltrust.Approve("gone", h, gone); err != nil {
		t.Fatal(err)
	}
	snap, _ := skilltrust.SnapshotPath("gone", h)
	if err := os.RemoveAll(snap); err != nil {
		t.Fatal(err)
	}
	reg := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "gone", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "gone")},
		{Name: "symlinked", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "symlinked")},
	}}
	if err := registry.Save(workdir, reg); err != nil {
		t.Fatal(err)
	}
	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	_ = runDoctor([]string{}, env)
	drain()
	out := outBuf.String()
	for _, want := range []string{
		"[warn] skill snapshots: 1 skill(s) — snapshot missing from the host store. Run each command from a host terminal:",
		"  [warn] gone                 omac register gone --harness opencode",
		"[warn] skill approvals: 1 skill(s) — could not be checked (fix the cause, then relaunch):",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "symlinked") && strings.Contains(line, "omac register") {
			t.Errorf("an uncheckable skill must not be told to re-register: %q", line)
		}
	}
}

// A skill whose folder was deleted gets one warning that names a working
// deregister command, not a failure plus a contradicting approval warning.
func TestDoctorReportsVanishedSkillOnce(t *testing.T) {
	isolateHome(t)
	workdir := t.TempDir()
	if err := registry.Save(workdir, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "local", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "local")}}}); err != nil {
		t.Fatal(err)
	}
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "global", Harness: "opencode", SkillDir: filepath.Join(t.TempDir(), "global")}}}); err != nil {
		t.Fatal(err)
	}
	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	code := runDoctor([]string{}, env)
	drain()
	out := outBuf.String()
	for _, want := range []string{
		"the next omac start for opencode removes the registration, or run: omac deregister local --harness opencode\n",
		"the next omac start or omac serve removes the registration, or run: omac deregister global --harness opencode --global\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"[fail]", "skill approvals"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("doctor output contains %q for a vanished skill:\n%s", unwanted, out)
		}
	}
	if code != ExitOK {
		t.Errorf("exit = %d, want ExitOK: the next launch removes the registration", code)
	}
}

// With one skill name registered for two harnesses and one copy deleted, the
// deregister command doctor prints removes the deleted copy, not the live one.
func TestDoctorDeregisterHintKeepsOtherHarnessCopy(t *testing.T) {
	isolateHome(t)
	workdir := t.TempDir()
	live := filepath.Join(workdir, ".claude", "skills", "dup")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSidecarManifest(t, live, "dup")
	if err := registry.Save(workdir, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "dup", Harness: "claude-code", SkillDir: filepath.Join(".claude", "skills", "dup")},
		{Name: "dup", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "dup")},
	}}); err != nil {
		t.Fatal(err)
	}
	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	_ = runDoctor([]string{}, env)
	drain()
	out := outBuf.String()
	hint := deregisterHint(t, out, "or run: ")

	env, _ = captureEnv(t, workdir)
	if code := runDeregister(strings.Fields(hint), env); code != ExitOK {
		t.Fatalf("omac deregister %s: exit = %d", hint, code)
	}
	reg, err := registry.Load(workdir)
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Registered) != 1 || reg.Registered[0].Harness != "claude-code" {
		t.Errorf("after omac deregister %s, registry = %+v, want only the live claude-code entry", hint, reg.Registered)
	}
}

// deregisterHint returns the arguments of the first `omac deregister` command
// that out prints after label.
func deregisterHint(t *testing.T, out, label string) string {
	t.Helper()
	_, hint, found := strings.Cut(out, label+"omac deregister ")
	if !found {
		t.Fatalf("no deregister hint after %q:\n%s", label, out)
	}
	hint, _, _ = strings.Cut(hint, "\n")
	return hint
}

// doctor shows one copy per skill name, the one a launch loads. A deleted copy
// behind it still gets its warning: here the OpenCode copy of "dup" behind the
// Claude Code copy, and the user-global "shadowed" behind the project's.
func TestDoctorReportsVanishedSkillBehindLiveCopyOfSameName(t *testing.T) {
	isolateHome(t)
	workdir := stageWorkdir(t, "shadowed")
	writeSidecarManifest(t, filepath.Join(workdir, ".opencode", "skills", "shadowed"), "shadowed")
	if err := registry.Save(workdir, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "shadowed", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "shadowed")},
	}}); err != nil {
		t.Fatal(err)
	}
	configHome := os.Getenv("XDG_CONFIG_HOME")
	liveDup := filepath.Join(configHome, "claude", "skills", "dup")
	if err := os.MkdirAll(liveDup, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSidecarManifest(t, liveDup, "dup")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "dup", Harness: "claude-code", SkillDir: liveDup},
		{Name: "dup", Harness: "opencode", SkillDir: filepath.Join(configHome, "opencode", "skills", "dup")},
		{Name: "shadowed", Harness: "opencode", SkillDir: filepath.Join(configHome, "opencode", "skills", "shadowed")},
	}}); err != nil {
		t.Fatal(err)
	}

	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	_ = runDoctor([]string{}, env)
	drain()
	out := outBuf.String()
	for _, want := range []string{
		"the next omac start or omac serve for opencode removes the registration, or run: omac deregister dup --harness opencode --global\n",
		"the next omac start or omac serve for opencode removes the registration, or run: omac deregister shadowed --harness opencode --global\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q:\n%s", want, out)
		}
	}
}

// A project registration that points outside the project is still removed
// from the project's registry: the command doctor prints must not select the
// user-global one.
func TestDoctorDeregisterHintStaysInTheLayerOfTheEntry(t *testing.T) {
	isolateHome(t)
	workdir := t.TempDir()
	if err := registry.Save(workdir, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "outside", Harness: "opencode", SkillDir: filepath.Join(t.TempDir(), "outside")},
	}}); err != nil {
		t.Fatal(err)
	}
	env, outBuf, _, drain := newPipeEnv(t, "")
	env.Workdir = workdir
	_ = runDoctor([]string{}, env)
	drain()
	want := "the next omac start removes the registration, or run: omac deregister outside --harness opencode\n"
	if out := outBuf.String(); !strings.Contains(out, want) {
		t.Errorf("doctor output missing %q:\n%s", want, out)
	}
}
