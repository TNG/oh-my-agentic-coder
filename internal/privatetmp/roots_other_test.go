//go:build !darwin

package privatetmp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateOffDarwinIsOneTempDirectory(t *testing.T) {
	d, err := Create()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Remove)

	if d.Cache != "" {
		t.Errorf("Cache = %q, want none", d.Cache)
	}
	if filepath.Dir(d.Temp) != filepath.Clean(os.TempDir()) {
		t.Errorf("Temp = %s, want a directory directly in %s", d.Temp, os.TempDir())
	}
	if !strings.HasPrefix(filepath.Base(d.Temp), NamePrefix) {
		t.Errorf("Temp = %s, want the name to start with %q", d.Temp, NamePrefix)
	}
}
