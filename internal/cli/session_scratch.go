package cli

import "github.com/TNG/oh-my-agentic-coder/internal/privatetmp"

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
	return privatetmp.CreateSingle()
}

// injectPrivateTemp hands the scratch space to `omac sandbox run`, which
// grants it and points the session at it.
func injectPrivateTemp(argv []string, scratch privatetmp.Dirs, plan sandboxPlan) []string {
	if !plan.Native {
		return argv
	}
	argv = injectSandboxFlag(argv, "--private-tmp", scratch.Temp)
	if scratch.Cache == "" {
		return argv
	}
	return injectSandboxFlag(argv, "--private-cache", scratch.Cache)
}
