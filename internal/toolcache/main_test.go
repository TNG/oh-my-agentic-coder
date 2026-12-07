package toolcache

import (
	"os"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

func TestMain(m *testing.M) {
	testenv.ClearXDGBaseDirs()
	// A nested omac exports OMAC_CACHE_DIR into these tests; the legacy
	// report would hide behind that guard, so unset the injection like the
	// XDG variables and let the tests exercise the real resolution.
	os.Unsetenv("OMAC_CACHE_DIR")
	os.Exit(m.Run())
}
