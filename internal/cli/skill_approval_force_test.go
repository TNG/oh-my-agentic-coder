package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/registry"
	"github.com/TNG/oh-my-agentic-coder/internal/skillstate"
	"github.com/TNG/oh-my-agentic-coder/internal/skilltrust"
)

// TestNotApprovedCommandForcesWhenRegisteredAtAnotherHash: a skill still
// registered at an older hash hits register's conflict guard without --force,
// so the printed command carries it; a never-approved skill whose recorded
// hash still matches does not need it.
func TestNotApprovedCommandForcesWhenRegisteredAtAnotherHash(t *testing.T) {
	isolateHome(t)
	workdir := stageWorkdir(t, "changed", "same")
	dir := func(n string) string { return filepath.Join(workdir, ".opencode", "skills", n) }
	changed := registry.Entry{Name: "changed", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "changed"), BundleHash: "sha256:0000"}
	_, err := approvedSpawnDir(skillCopyOf(changed, dir("changed"), workdir), "")
	var r *spawnRefusal
	if !errors.As(err, &r) || r.Kind != skillstate.NotApproved {
		t.Fatalf("err = %v, want NotApproved", err)
	}
	if got := r.Problem().Fix; got != "omac register changed --harness opencode --force" {
		t.Errorf("Fix = %q, want the forced command", got)
	}
	if !strings.Contains(err.Error(), "--force`") {
		t.Errorf("Error() lacks --force: %v", err)
	}
	same := registry.Entry{Name: "same", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "same"), BundleHash: bundleHashOf(t, dir("same"))}
	_, err = approvedSpawnDir(skillCopyOf(same, dir("same"), workdir), "")
	if !errors.As(err, &r) || r.Problem().Fix != "omac register same --harness opencode" {
		t.Errorf("unchanged skill must not be forced: %v", err)
	}
}

// TestSnapshotRefusalsForceWhenRegisteredAtAnotherHash: the --force decision
// does not depend on which refusal the gate raises. A copy approved at its
// current hash but registered at an older one, whose snapshot is gone, still
// hits register's conflict guard, so the rebuild command must carry --force.
func TestSnapshotRefusalsForceWhenRegisteredAtAnotherHash(t *testing.T) {
	isolateHome(t)
	workdir := stageWorkdir(t, "gone")
	dir := filepath.Join(workdir, ".opencode", "skills", "gone")
	h := bundleHashOf(t, dir)
	if err := skilltrust.Approve("gone", h, dir); err != nil {
		t.Fatal(err)
	}
	snap, _ := skilltrust.SnapshotPath("gone", h)
	if err := os.RemoveAll(snap); err != nil {
		t.Fatal(err)
	}
	e := registry.Entry{Name: "gone", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "gone"), BundleHash: "sha256:0000"}
	_, err := approvedSpawnDir(skillCopyOf(e, dir, workdir), "")
	var r *spawnRefusal
	if !errors.As(err, &r) || r.Kind != skillstate.SnapshotMissing {
		t.Fatalf("err = %v, want SnapshotMissing", err)
	}
	if got := r.Problem().Fix; got != "omac register gone --harness opencode --force" {
		t.Errorf("Fix = %q, want the forced command", got)
	}
}

// TestNotApprovedCommandForcesLegacyEntryWithoutHash: an entry registered
// before bundle hashes existed records none, and register compares that empty
// hash against the current one, so the printed command needs --force as well.
func TestNotApprovedCommandForcesLegacyEntryWithoutHash(t *testing.T) {
	isolateHome(t)
	workdir := stageWorkdir(t, "legacy")
	dir := filepath.Join(workdir, ".opencode", "skills", "legacy")
	e := registry.Entry{Name: "legacy", Harness: "opencode", SkillDir: filepath.Join(".opencode", "skills", "legacy")}
	_, err := approvedSpawnDir(skillCopyOf(e, dir, workdir), "")
	var r *spawnRefusal
	if !errors.As(err, &r) || r.Kind != skillstate.NotApproved {
		t.Fatalf("err = %v, want NotApproved", err)
	}
	if got := r.Problem().Fix; got != "omac register legacy --harness opencode --force" {
		t.Errorf("Fix = %q, want the forced command", got)
	}
}
