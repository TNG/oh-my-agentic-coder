//go:build e2e || e2e_fast

package e2e

import (
	"os"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

func TestMain(m *testing.M) {
	testenv.ClearXDGBaseDirs()
	code := m.Run()
	_ = os.RemoveAll(e2eCacheBase())
	os.Exit(code)
}
