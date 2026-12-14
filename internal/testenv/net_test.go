package testenv

import (
	"fmt"
	"testing"
)

// recordTB captures SkipOrFailCI's decision without ending the test. Fatal
// panics because testing.T.Fatal never returns; the caller recovers it.
type recordTB struct {
	testing.TB
	skipped bool
	fatal   string
}

func (r *recordTB) Helper() {}

func (r *recordTB) Skip(args ...any) { r.skipped = true }

func (r *recordTB) Fatal(args ...any) {
	r.fatal = fmt.Sprint(args...)
	panic(fatalStop{})
}

type fatalStop struct{}

func callSkipOrFailCI(tb *recordTB) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(fatalStop); !ok {
				panic(r)
			}
		}
	}()
	SkipOrFailCI(tb, "probe unavailable: %v", 1)
}

func TestSkipOrFailCIFollowsCI(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	local := &recordTB{}
	callSkipOrFailCI(local)
	if !local.skipped || local.fatal != "" {
		t.Errorf("outside CI: skipped=%v fatal=%q, want a skip", local.skipped, local.fatal)
	}

	t.Setenv("GITHUB_ACTIONS", "true")
	ci := &recordTB{}
	callSkipOrFailCI(ci)
	if ci.skipped || ci.fatal == "" {
		t.Errorf("in CI: skipped=%v fatal=%q, want a failure", ci.skipped, ci.fatal)
	}
}
