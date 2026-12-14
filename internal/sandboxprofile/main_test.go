package sandboxprofile

import (
	"os"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

func TestMain(m *testing.M) {
	testenv.ClearXDGBaseDirs()
	os.Exit(m.Run())
}
