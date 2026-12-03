//go:build e2e || e2e_fast

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// maxE2EJobMinutes caps a job that runs end-to-end tests. A healthy full
// attempt takes about 17 minutes, so the cap allows one attempt plus a retry,
// not an unbounded series of them.
const maxE2EJobMinutes = 50

type workflowStep struct {
	Run string `yaml:"run"`
}

type workflowJob struct {
	TimeoutMinutes *int           `yaml:"timeout-minutes"`
	RunsOn         any            `yaml:"runs-on"`
	Uses           string         `yaml:"uses"`
	Steps          []workflowStep `yaml:"steps"`
}

// needsTimeout reports whether a job can run in-guest timers that a stalled
// guest would not service: an e2e workflow, a Windows/WSL2 runner, or a step
// that runs the e2e suite.
func needsTimeout(fileName string, job workflowJob) bool {
	if job.Uses != "" {
		// A reusable-workflow job cannot declare timeout-minutes; the called
		// workflow must be checked in the file where its jobs are defined.
		return false
	}
	if strings.HasPrefix(fileName, "e2e") ||
		strings.Contains(strings.ToLower(fmt.Sprint(job.RunsOn)), "windows") {
		return true
	}
	for _, step := range job.Steps {
		if strings.Contains(step.Run, "-tags=e2e") || strings.Contains(step.Run, "-tags e2e") {
			return true
		}
	}
	return false
}

// TestE2EWorkflowJobsHaveBoundedTimeout asserts that every job which can run
// e2e tests, or which runs on a Windows/WSL2 runner, declares a
// timeout-minutes no larger than maxE2EJobMinutes.
//
// One opencode/WSL2 leg on 2026-12-03 spent 2h17m; its first attempt alone
// spent 2h0m, including 113 minutes with the guest stalled. The test's
// five-minute deadline, its WaitDelay timer and the go command's backup alarm
// were all overdue and only expired when the guest resumed. No Go change can
// bound that; timeout-minutes is enforced by the runner on the host. See
// https://github.com/TNG/oh-my-agentic-coder/actions/runs/47080066032.
func TestE2EWorkflowJobsHaveBoundedTimeout(t *testing.T) {
	// Controls for the selector itself, so the scan cannot pass by checking
	// nothing or by missing a new form of the e2e invocation.
	for _, tc := range []struct {
		name     string
		fileName string
		job      workflowJob
		want     bool
	}{
		{"e2e workflow", "e2e.yml", workflowJob{}, true},
		{"windows runner", "ci.yml", workflowJob{RunsOn: "windows-latest"}, true},
		{"windows runner list", "ci.yml", workflowJob{RunsOn: []any{"self-hosted", "windows"}}, true},
		{"equals form", "ci.yml", workflowJob{Steps: []workflowStep{{Run: "go test -tags=e2e ./internal/e2e/"}}}, true},
		{"space form", "ci.yml", workflowJob{Steps: []workflowStep{{Run: "go test -tags e2e ./internal/e2e/"}}}, true},
		{"unrelated job", "ci.yml", workflowJob{Steps: []workflowStep{{Run: "go test ./internal/cli/"}}}, false},
		{"reusable workflow", "ci.yml", workflowJob{Uses: "org/repo/.github/workflows/x.yml@main"}, false},
	} {
		if got := needsTimeout(tc.fileName, tc.job); got != tc.want {
			t.Errorf("control %q: needsTimeout() = %v, want %v", tc.name, got, tc.want)
		}
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("control: no workflow files found")
	}

	var checked int
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var wf struct {
			Jobs map[string]workflowJob `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("%s: not parseable as YAML: %v", path, err)
		}
		base := filepath.Base(path)
		for name, job := range wf.Jobs {
			if !needsTimeout(base, job) {
				continue
			}
			checked++
			if job.TimeoutMinutes == nil {
				t.Errorf("%s: job %q has no timeout-minutes: a wedged attempt can run to GitHub's job ceiling",
					base, name)
				continue
			}
			if *job.TimeoutMinutes > maxE2EJobMinutes {
				t.Errorf("%s: job %q timeout-minutes = %d, want <= %d: one wedged attempt could take hours",
					base, name, *job.TimeoutMinutes, maxE2EJobMinutes)
			}
		}
	}
	if checked == 0 {
		t.Fatal("control: the scan selected no jobs; the fixture is broken, not the property")
	}
}
