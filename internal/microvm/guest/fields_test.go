package guest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Agent.Listen and Agent.Dial are nil in the real guest; only the listen
// and dial methods fall back to the network. Calling the fields directly
// works in tests, which set them, and crashes the guest.
func TestAgentNetworkFieldsAreUsedOnlyThroughTheirMethods(t *testing.T) {
	direct := regexp.MustCompile(`a\.(Listen|Dial)\(`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if direct.MatchString(line) && !strings.Contains(line, "return a.") {
				t.Errorf("%s:%d calls the field directly; use a.listen or a.dial: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
