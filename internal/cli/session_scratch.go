package cli

import (
	"os"

	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
)

// createPrivateTemp is replaced in tests: inside an omac session the user's
// temp and cache directory are closed.
var createPrivateTemp = privatetmp.Create

// newSessionScratch returns the scratch space of one launch. Under omac's
// own sandbox that is a private pair, which the sandbox grants instead of
// the user's whole temp tree. Without that sandbox nothing is isolated, so
// the launch keeps a plain directory in the default temp directory.
func newSessionScratch(noSandbox bool, plan sandboxPlan) (privatetmp.Dirs, error) {
	if !noSandbox && plan.Native {
		return createPrivateTemp()
	}
	dir, err := os.MkdirTemp("", privatetmp.NamePrefix)
	if err != nil {
		return privatetmp.Dirs{}, err
	}
	return privatetmp.Dirs{Temp: dir}, nil
}

// injectPrivateTemp hands the pair to `omac sandbox run`. A launch without
// a cache directory needs no handover: its temp directory is granted by the
// launcher template.
func injectPrivateTemp(argv []string, scratch privatetmp.Dirs, plan sandboxPlan) []string {
	if !plan.Native || scratch.Cache == "" {
		return argv
	}
	argv = injectSandboxFlag(argv, "--private-tmp", scratch.Temp)
	return injectSandboxFlag(argv, "--private-cache", scratch.Cache)
}
