package cli

// --skip-unregistered also starts without the registered skills omac cannot
// vouch for (changed since registration, or with a broken omac.yaml), on
// `omac start` and `omac serve` alike, and the removed --accept-skill-changes
// names its replacement.
//
// The launch tests run a real `omac start` without a sandbox, like
// TestLaunchReportsRefusalsOnce, so they need a short TMPDIR (see
// docs/contributing/testing.md).

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/facade"
	"github.com/TNG/oh-my-agentic-coder/internal/registry"
	"github.com/TNG/oh-my-agentic-coder/internal/secrets"
	"github.com/TNG/oh-my-agentic-coder/internal/skillstate"
	"github.com/TNG/oh-my-agentic-coder/internal/skilltrust"
	"github.com/TNG/oh-my-agentic-coder/internal/supervisor"
	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

func TestRemovedAcceptSkillChangesFlagNamesReplacement(t *testing.T) {
	for _, spelling := range []string{"--accept-skill-changes", "-accept-skill-changes", "--accept-skill-changes=true"} {
		t.Run(spelling, func(t *testing.T) {
			env, stderr := launchTestEnv(t, t.TempDir())
			if _, code := parseLaunchArgs("start", []string{spelling}, env); code != ExitMisuse {
				t.Errorf("start: code = %d, want ExitMisuse", code)
			}
			assertRemovedFlagMessage(t, stderr(), "omac start")

			env, stderr = launchTestEnv(t, t.TempDir())
			if _, ok := parseServeArgs([]string{spelling}, env); ok {
				t.Error("serve accepted the removed flag")
			}
			assertRemovedFlagMessage(t, stderr(), "omac serve")
		})
	}
}

func assertRemovedFlagMessage(t *testing.T, out, prefix string) {
	t.Helper()
	if !strings.Contains(out, prefix+": --accept-skill-changes was removed; use --skip-unregistered") {
		t.Errorf("stderr does not name the replacement:\n%s", out)
	}
	// The generic unknown-flag hint would send the flag to the harness.
	if strings.Contains(out, "pass harness flags after --") {
		t.Errorf("stderr suggests passing the removed flag to the harness:\n%s", out)
	}
}

func TestParseServeArgs_SkipUnregistered(t *testing.T) {
	parsed, ok := parseServeArgs([]string{"--skip-unregistered"}, devnullEnv(t))
	if !ok || !parsed.skipUnregistered {
		t.Fatal("--skip-unregistered was not parsed")
	}
}

// stageApprovedSkill registers name in wd for opencode and approves its
// current files, as `omac register` from a host terminal does.
func stageApprovedSkill(t *testing.T, wd, name string) string {
	t.Helper()
	rel := filepath.Join(".opencode", "skills", name)
	stageRefusedSkill(t, wd, name, rel)
	dir := filepath.Join(wd, rel)
	if err := skilltrust.Approve(name, bundleHashOf(t, dir), dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// reregister records and approves the current files of name, as
// `omac register <name> --force` from a host terminal does.
func reregister(t *testing.T, wd, name, dir string) {
	t.Helper()
	hash := bundleHashOf(t, dir)
	if err := skilltrust.Approve(name, hash, dir); err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	for i := range reg.Registered {
		if reg.Registered[i].Name == name {
			reg.Registered[i].BundleHash = hash
		}
	}
	if err := registry.Save(wd, reg); err != nil {
		t.Fatal(err)
	}
}

func appendToManifest(t *testing.T, dir, block string) {
	t.Helper()
	manifest, err := os.ReadFile(filepath.Join(dir, "omac.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "omac.yaml"), string(manifest)+block)
}

// stageEarlierApproval leaves the files of name at an approved v1 while its
// registration records a later v2, as after switching back to an older
// branch. Its sidecar is this test binary, so a launch can run it.
func stageEarlierApproval(t *testing.T, wd, name string) (dir, v1 string) {
	t.Helper()
	dir = stageApprovedSkill(t, wd, name)
	writeTestSidecarManifest(t, dir, name)
	reregister(t, wd, name, dir)
	v1 = bundleHashOf(t, dir)
	skillMD := filepath.Join(dir, "SKILL.md")
	writeTestFile(t, skillMD, "v2\n")
	reregister(t, wd, name, dir)
	if err := os.Remove(skillMD); err != nil {
		t.Fatal(err)
	}
	return dir, v1
}

// requiredRegionField is an omac.yaml config block with one required field no
// store provides.
const requiredRegionField = "  config:\n    - name: REGION\n      type: string\n      description: region\n      required: true\n"

// launchSkills runs `omac start` on wd without a sandbox and returns the exit
// code, stderr and the audit log ("" when the launch stopped before it).
func launchSkills(t *testing.T, wd string, args ...string) (int, string, string) {
	t.Helper()
	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Skipf("no true binary on PATH: %v", err)
	}
	env, stderr := launchTestEnv(t, wd)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	code := runStart(append(args, "--audit-log", auditPath, "--no-sandbox", "--inner", trueBin), env)
	logged, _ := os.ReadFile(auditPath)
	return code, stderr(), string(logged)
}

func assertContains(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestSkipUnregisteredStartsWithoutChangedSkill(t *testing.T) {
	requireLaunchSocket(t)
	isolateHome(t)
	wd := t.TempDir()
	dir := stageApprovedSkill(t, wd, "demo")
	writeTestFile(t, filepath.Join(dir, "SKILL.md"), "planted instructions\n")

	code, out, _ := launchSkills(t, wd)
	if code != ExitConfigInvalid {
		t.Errorf("without the flag: exit = %d, want ExitConfigInvalid\n%s", code, out)
	}
	assertContains(t, out, "files changed since register", "add --skip-unregistered: omac start --skip-unregistered")

	code, out, logged := launchSkills(t, wd, "--skip-unregistered")
	if code != ExitOK {
		t.Fatalf("with the flag: exit = %d, want ExitOK\n%s", code, out)
	}
	assertContains(t, out, "1 skill(s) will not run this session",
		"demo — re-register with: omac register demo --harness opencode --force")
	if strings.Contains(out, "refusing to start") {
		t.Errorf("the launch was refused:\n%s", out)
	}
	assertContains(t, logged, `"type":"route.state"`, `"skill":"demo"`, `"state":"broken"`)
}

// A changed omac.yaml that asks for a value nobody supplied must not stop a
// launch with the flag: the changed skill does not run, so its values are
// not read at all.
func TestSkipUnregisteredIgnoresValuesOfChangedSkill(t *testing.T) {
	requireLaunchSocket(t)
	isolateHome(t)
	wd := t.TempDir()
	dir := stageApprovedSkill(t, wd, "demo")
	appendToManifest(t, dir, requiredRegionField)

	code, out, _ := launchSkills(t, wd)
	if code == ExitOK {
		t.Fatalf("without the flag the launch started:\n%s", out)
	}
	// The change itself is reported, not only the missing value.
	assertContains(t, out, "files changed since register", "REGION")

	code, out, _ = launchSkills(t, wd, "--skip-unregistered")
	if code != ExitOK {
		t.Fatalf("with the flag: exit = %d, want ExitOK\n%s", code, out)
	}
	assertContains(t, out, "demo — re-register with: omac register demo --harness opencode --force")
}

func TestSkipUnregisteredStartsWithoutBrokenManifest(t *testing.T) {
	requireLaunchSocket(t)
	isolateHome(t)
	wd := t.TempDir()
	dir := stageApprovedSkill(t, wd, "demo")
	writeTestFile(t, filepath.Join(dir, "omac.yaml"), "name: demo\n")

	code, out, _ := launchSkills(t, wd)
	if code != ExitConfigInvalid {
		t.Errorf("without the flag: exit = %d, want ExitConfigInvalid\n%s", code, out)
	}
	assertContains(t, out, "omac.yaml broken", "add --skip-unregistered")

	code, out, logged := launchSkills(t, wd, "--skip-unregistered")
	if code != ExitOK {
		t.Fatalf("with the flag: exit = %d, want ExitOK\n%s", code, out)
	}
	assertContains(t, out, "Broken omac.yaml: missing, unreadable or without a sidecar block",
		"demo — re-register with: omac register demo --harness opencode --force")
	assertContains(t, logged, `"skill":"demo"`, `"state":"broken"`, "omac.yaml: ")
}

// Discovery only checks that omac.yaml exists, so an unregistered skill with
// a broken one is skipped like any other unregistered skill.
func TestSkipUnregisteredStartsWithoutUnregisteredBrokenManifest(t *testing.T) {
	requireLaunchSocket(t)
	isolateHome(t)
	wd := t.TempDir()
	stageSkillWithSidecar(t, wd, "garbled", "::: not yaml\n")

	code, out, _ := launchSkills(t, wd, "--skip-unregistered")
	if code != ExitOK {
		t.Fatalf("exit = %d, want ExitOK\n%s", code, out)
	}
	assertContains(t, out, "garbled — register with: omac register garbled")
}

// Without the flag nothing changes: a missing value aborts the launch even
// for a registered skill the spawn gate refuses.
func TestStartWithoutFlagStillChecksValuesOfRefusedSkills(t *testing.T) {
	requireLaunchSocket(t)
	isolateHome(t)
	wd := t.TempDir()
	rel := filepath.Join(".opencode", "skills", "demo")
	dir := filepath.Join(wd, rel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSidecarManifest(t, dir, "demo")
	appendToManifest(t, dir, requiredRegionField)
	e := registry.Entry{Name: "demo", Harness: "opencode", SkillDir: rel, BundleHash: bundleHashOf(t, dir)}
	if err := registry.Save(wd, &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{e}}); err != nil {
		t.Fatal(err)
	}

	code, out, _ := launchSkills(t, wd)
	if code != ExitSecretRefused {
		t.Errorf("without the flag: exit = %d, want ExitSecretRefused\n%s", code, out)
	}
	assertContains(t, out, "required config field missing")

	code, out, _ = launchSkills(t, wd, "--skip-unregistered")
	if code != ExitOK {
		t.Fatalf("with the flag: exit = %d, want ExitOK\n%s", code, out)
	}
	assertContains(t, out, "demo — re-register with: omac register demo --harness opencode")
}

// A changed skill whose files match a version approved earlier runs that
// version's snapshot under the flag.
func TestPreflightRunsEarlierApprovalOnlyWithFlag(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	_, v1 := stageEarlierApproval(t, wd, "demo")
	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	store := autoRegisterConfig(t, wd)

	pf, err := preflightSkills(skillstate.Options{}, reg, wd, store, false)
	defer pf.zero()
	if err != nil {
		t.Fatal(err)
	}
	if !skillstate.Has(pf.problems, skillstate.BundleDrift) {
		t.Errorf("without the flag: problems = %+v, want bundle drift", pf.problems)
	}

	flagged, err := preflightSkills(skillstate.Options{}, reg, wd, store, true)
	defer flagged.zero()
	if err != nil {
		t.Fatal(err)
	}
	snapV1, _ := skilltrust.SnapshotPath("demo", v1)
	if len(flagged.problems) != 0 || len(flagged.gate.approved) != 1 || flagged.gate.approved[0].AbsDir != snapV1 {
		t.Fatalf("with the flag: problems = %+v, approved = %+v, want demo run from the v1 snapshot %s",
			flagged.problems, flagged.gate.approved, snapV1)
	}
	if len(flagged.gate.earlier) != 1 {
		t.Fatalf("earlier = %+v, want demo", flagged.gate.earlier)
	}
}

// The launch warns about the earlier approved version it runs and audits it.
func TestSkipUnregisteredRunsEarlierApprovalWithWarning(t *testing.T) {
	requireLaunchSocket(t)
	testenv.RequireLoopback(t) // the sidecar's health check
	isolateHome(t)
	wd := t.TempDir()
	stageEarlierApproval(t, wd, "demo")

	code, out, logged := launchSkills(t, wd, "--skip-unregistered")
	if code != ExitOK {
		t.Fatalf("exit = %d, want ExitOK\n%s", code, out)
	}
	assertContains(t, out, `omac start: warning: skill "demo"`, "runs a version approved earlier",
		"omac register demo --harness opencode --force")
	assertContains(t, logged, `"skill":"demo"`, `"state":"earlier-approval"`)
}

// With the flag, values are read after the gate: an approved skill must still
// get them.
func TestPreflightFillsApprovedSkillsWithFlag(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	rel := filepath.Join(".opencode", "skills", "demo")
	dir := filepath.Join(wd, rel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSidecarManifest(t, dir, "demo")
	appendToManifest(t, dir, "  config:\n    - name: REGION\n      type: string\n      description: region\n      default: eu\n")
	hash := bundleHashOf(t, dir)
	reg := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "demo", Harness: "opencode", SkillDir: rel, BundleHash: hash}}}
	if err := skilltrust.Approve("demo", hash, dir); err != nil {
		t.Fatal(err)
	}

	pf, err := preflightSkills(skillstate.Options{}, reg, wd, autoRegisterConfig(t, wd), true)
	defer pf.zero()
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.gate.approved) != 1 || pf.gate.approved[0].Config["REGION"] != "eu" {
		t.Fatalf("approved = %+v, want demo with REGION=eu", pf.gate.approved)
	}
}

// With the flag, the keychain is read only for the skill the gate lets
// through, and its secret reaches the audit redactor exactly once.
func TestPreflightReadsSecretsOnlyOfApprovedSkillsWithFlag(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	const tokenSecret = "  secrets:\n    - name: TOKEN\n"
	for _, name := range []string{"approved", "changed"} {
		dir := stageApprovedSkill(t, wd, name)
		appendToManifest(t, dir, tokenSecret)
		reregister(t, wd, name, dir)
	}
	writeTestFile(t, filepath.Join(wd, ".opencode", "skills", "changed", "SKILL.md"), "planted instructions\n")
	brokenDir := stageApprovedSkill(t, wd, "broken")
	writeTestFile(t, filepath.Join(brokenDir, "omac.yaml"), "name: broken\n")
	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}

	var reads []string
	opts := skillstate.Options{Keychain: func(_, skill, name string) (secrets.Secret, error) {
		reads = append(reads, skill+"/"+name)
		return secrets.NewSecretString(skill + "-token"), nil
	}}
	pf, err := preflightSkills(opts, reg, wd, autoRegisterConfig(t, wd), true)
	defer pf.zero()
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.problems) != 0 || len(pf.gate.approved) != 1 || len(pf.gate.refused) != 2 {
		t.Fatalf("problems = %+v, approved = %d, refused = %+v; want approved alone to run",
			pf.problems, len(pf.gate.approved), pf.gate.refused)
	}
	if want := []string{"approved/TOKEN"}; !slices.Equal(reads, want) {
		t.Errorf("keychain reads = %v, want %v", reads, want)
	}
	if got, want := pf.secretValues(), []string{"approved-token"}; !slices.Equal(got, want) {
		t.Errorf("secretValues = %v, want %v", got, want)
	}
}

// With the flag, a missing value of a skill that will run still aborts the
// launch.
func TestSkipUnregisteredRefusesMissingValueOfApprovedSkill(t *testing.T) {
	isolateHome(t)
	wd := t.TempDir()
	dir := stageApprovedSkill(t, wd, "demo")
	appendToManifest(t, dir, requiredRegionField)
	reregister(t, wd, "demo", dir)

	code, out, _ := launchSkills(t, wd, "--skip-unregistered")
	if code != ExitSecretRefused {
		t.Errorf("exit = %d, want ExitSecretRefused\n%s", code, out)
	}
	assertContains(t, out, "required config field missing", "REGION")
}

func TestCheckGlobalDriftSkipUnregisteredSkipsUnregistered(t *testing.T) {
	s := newServeServerForTest(t)
	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	s.skipUnregistered = true
	stageUserGlobalSkill(t, "weather")

	if code := s.checkGlobalDrift(); code != ExitOK {
		t.Fatalf("exit = %d, want ExitOK\n%s", code, stderr())
	}
	assertContains(t, stderr(), "continuing without unregistered skills", "weather — register with: omac register weather")

	rec := &recordingAuditor{}
	s.auditor = rec
	s.auditSkippedUnregistered()
	if len(rec.events) != 1 || rec.events[0].Type != audit.TypeRouteState || rec.events[0].Skill != "weather" || rec.events[0].State != "skipped-unregistered" {
		t.Errorf("audit events = %+v, want one skipped-unregistered route.state for weather", rec.events)
	}
}

func TestCheckGlobalDriftSkipUnregisteredPassesChangedAndBroken(t *testing.T) {
	s := newServeServerForTest(t)
	changed := stageUserGlobalSkill(t, "changed")
	writeSidecarManifest(t, changed, "changed")
	broken := stageUserGlobalSkill(t, "broken")
	reg := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "changed", Harness: "opencode", SkillDir: changed, BundleHash: "sha256:stale"},
		{Name: "broken", Harness: "opencode", SkillDir: broken, BundleHash: bundleHashOf(t, broken)},
	}}
	if err := registry.SaveGlobal(reg); err != nil {
		t.Fatal(err)
	}

	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	if code := s.checkGlobalDrift(); code == ExitOK {
		t.Fatal("without the flag serve started")
	}
	assertContains(t, stderr(), "add --skip-unregistered: omac serve --skip-unregistered")

	s.skipUnregistered = true
	if code := s.checkGlobalDrift(); code != ExitOK {
		t.Fatalf("with the flag: exit = %d, want ExitOK\n%s", code, stderr())
	}
}

// Under the flag serve lists the changed and broken user-global skills it
// starts without, with the command that fixes each, like `omac start`. The
// run fails later on purpose, at the missing --workdir, after the report.
func TestRunServeSkipUnregisteredListsRefusedGlobalSkills(t *testing.T) {
	requireLaunchSocket(t)
	isolateHome(t)
	changed := stageUserGlobalSkill(t, "changed")
	writeSidecarManifest(t, changed, "changed")
	broken := stageUserGlobalSkill(t, "broken")
	reg := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "changed", Harness: "opencode", SkillDir: changed, BundleHash: "sha256:stale"},
		{Name: "broken", Harness: "opencode", SkillDir: broken, BundleHash: bundleHashOf(t, broken)},
	}}
	if err := registry.SaveGlobal(reg); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing")

	env, stderr := launchTestEnv(t, t.TempDir())
	code := runServe([]string{"--no-inner", "--no-sandbox", "--skip-unregistered", "--workdir", missing}, env)
	out := stderr()
	if code != ExitIOError || !strings.Contains(out, "pre-activate") {
		t.Fatalf("exit = %d, want ExitIOError at pre-activate\n%s", code, out)
	}
	assertContains(t, out, "omac serve: 2 skill(s) will not run this session",
		"Current version not approved", "changed — re-register with: omac register changed --harness opencode --global --force",
		"Broken omac.yaml", "broken — re-register with: omac register broken --harness opencode --global --force")
}

// bringUp leaves a changed skill to the spawn gate under the flag, the same
// rule start applies.
func TestBringUpSkipUnregisteredLeavesDriftToGate(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	dir := stageApprovedSkill(t, wd, "demo")
	writeTestFile(t, filepath.Join(dir, "SKILL.md"), "planted instructions\n")
	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadWorkdirConfig(wd)
	if err != nil {
		t.Fatal(err)
	}

	sr := s.bringUp(reg.Registered[0], dir, wd, "ns", "", cfg)
	if !strings.Contains(sr.Detail, "files changed since register") {
		t.Errorf("without the flag: detail = %q, want the drift refusal", sr.Detail)
	}

	s.skipUnregistered = true
	sr = s.bringUp(reg.Registered[0], dir, wd, "ns", "", cfg)
	if !strings.Contains(sr.Detail, "not host-approved") || !strings.Contains(sr.Detail, "omac register demo --harness opencode --force") {
		t.Errorf("with the flag: detail = %q, want the spawn gate's refusal", sr.Detail)
	}
}

// serve runs the earlier approved version under the flag, and warns and
// audits it like start.
func TestBringUpSkipUnregisteredRunsEarlierApprovalWithWarning(t *testing.T) {
	testenv.RequireLoopback(t) // the sidecar's health check
	s := newServeServerForTest(t)
	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	rec := &recordingAuditor{}
	s.auditor = rec
	s.sup = supervisor.New(nil, audit.Nop(), skillSpawnAuthorizer)
	t.Cleanup(func() { s.sup.ShutdownAll(5 * time.Second) })
	s.skipUnregistered = true
	wd := t.TempDir()
	dir, _ := stageEarlierApproval(t, wd, "demo")
	reg, err := registry.Load(wd)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadWorkdirConfig(wd)
	if err != nil {
		t.Fatal(err)
	}

	sr := s.bringUp(reg.Registered[0], dir, wd, "ns", "", cfg)
	if sr.State != facade.RouteReady {
		t.Fatalf("state = %s (%s), want ready", sr.State, sr.Detail)
	}
	assertContains(t, stderr(), `omac serve: warning: skill "demo"`, "runs a version approved earlier")
	if !slices.ContainsFunc(rec.events, func(ev audit.Event) bool {
		return ev.Type == audit.TypeRouteState && ev.Skill == "demo" && ev.State == "earlier-approval"
	}) {
		t.Errorf("audit events = %+v, want an earlier-approval route.state for demo", rec.events)
	}
}

// serve audits the unregistered skills it goes on without right after
// session.start. The run starts and ends a real inner command.
func TestRunServeAuditsSkippedUnregisteredInsideSession(t *testing.T) {
	requireLaunchSocket(t)
	isolateHome(t)
	stageUserGlobalSkill(t, "weather")
	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Skipf("no true binary on PATH: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	env, stderr := launchTestEnv(t, t.TempDir())
	if code := runServe([]string{"--no-sandbox", "--skip-unregistered", "--audit-log", auditPath, "--inner", trueBin}, env); code != ExitOK {
		t.Fatalf("exit = %d, want ExitOK\n%s", code, stderr())
	}
	logged, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(logged), `"type":"session.start"`)
	skip := strings.Index(string(logged), `"state":"skipped-unregistered"`)
	if start < 0 || skip < start {
		t.Errorf("want a skipped-unregistered route.state after session.start:\n%s", logged)
	}
}

// The flag reaches serve's global-skill check through runServe, not only
// through tests that set the field. The run fails later on purpose, at the
// missing --workdir, once it is past that check.
func TestRunServeSkipUnregisteredReachesGlobalCheck(t *testing.T) {
	requireLaunchSocket(t)
	isolateHome(t)
	stageUserGlobalSkill(t, "weather")
	missing := filepath.Join(t.TempDir(), "missing")

	env, stderr := launchTestEnv(t, t.TempDir())
	if code := runServe([]string{"--no-inner", "--no-sandbox", "--workdir", missing}, env); code != ExitPrerequisiteMissing {
		t.Errorf("without the flag: exit = %d, want ExitPrerequisiteMissing\n%s", code, stderr())
	}

	env, stderr = launchTestEnv(t, t.TempDir())
	code := runServe([]string{"--no-inner", "--no-sandbox", "--skip-unregistered", "--workdir", missing}, env)
	if out := stderr(); code != ExitIOError || !strings.Contains(out, "pre-activate") {
		t.Errorf("with the flag: exit = %d, want ExitIOError at pre-activate\n%s", code, out)
	}
}
