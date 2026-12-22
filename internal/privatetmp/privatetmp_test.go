package privatetmp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assertPrivateDir(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is not a directory", path)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("%s has permission %o, want 700", path, perm)
	}
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func TestCreateInMakesPairWithOneName(t *testing.T) {
	tempRoot, cacheRoot := t.TempDir(), t.TempDir()

	d, err := CreateIn(tempRoot, cacheRoot)
	if err != nil {
		t.Fatal(err)
	}

	if filepath.Dir(d.Temp) != tempRoot {
		t.Errorf("Temp = %s, want a directory directly in %s", d.Temp, tempRoot)
	}
	if filepath.Dir(d.Cache) != cacheRoot {
		t.Errorf("Cache = %s, want a directory directly in %s", d.Cache, cacheRoot)
	}
	name := filepath.Base(d.Temp)
	if filepath.Base(d.Cache) != name {
		t.Errorf("names differ: %s and %s", d.Temp, d.Cache)
	}
	if !strings.HasPrefix(name, NamePrefix) {
		t.Errorf("name %q does not start with %q", name, NamePrefix)
	}
	assertPrivateDir(t, d.Temp)
	assertPrivateDir(t, d.Cache)
	if d.Suffix() != name {
		t.Errorf("Suffix() = %q, want %q", d.Suffix(), name)
	}
}

func TestCreateInFailureLeavesNothingBehind(t *testing.T) {
	tempRoot := t.TempDir()
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := CreateIn(tempRoot, notADir); err == nil {
		t.Fatal("CreateIn succeeded with a cache root that is a file")
	}

	if left := entries(t, tempRoot); len(left) != 0 {
		t.Errorf("temp root still holds %v", left)
	}
}

func TestCreateInNeverAdoptsAnExistingDirectory(t *testing.T) {
	tempRoot, cacheRoot := t.TempDir(), t.TempDir()
	const name = NamePrefix + "taken"
	foreign := filepath.Join(cacheRoot, name, "foreign.txt")
	if err := os.Mkdir(filepath.Dir(foreign), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(foreign, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := createNamed(tempRoot, cacheRoot, name); err == nil {
		t.Fatal("createNamed adopted a cache directory that already existed")
	}

	if got, err := os.ReadFile(foreign); err != nil || string(got) != "keep" {
		t.Errorf("foreign file changed: %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(tempRoot, name)); !os.IsNotExist(err) {
		t.Errorf("temp directory was left behind (stat error: %v)", err)
	}
}

func TestCreateInTwiceGivesDistinctPairs(t *testing.T) {
	tempRoot, cacheRoot := t.TempDir(), t.TempDir()
	first, err := CreateIn(tempRoot, cacheRoot)
	if err != nil {
		t.Fatal(err)
	}
	second, err := CreateIn(tempRoot, cacheRoot)
	if err != nil {
		t.Fatal(err)
	}
	if first.Temp == second.Temp {
		t.Fatalf("both pairs are named %s", first.Temp)
	}

	first.Remove()

	for _, gone := range first.Paths() {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("%s survived Remove (stat error: %v)", gone, err)
		}
	}
	assertPrivateDir(t, second.Temp)
	assertPrivateDir(t, second.Cache)
}

// omac hands the directory to `omac sandbox run` with --private-tmp, which
// takes only absolute paths.
func TestCreateSingleIsAbsoluteWithARelativeTMPDIR(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("TMPDIR", ".")

	d, err := CreateSingle()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Remove)

	if !filepath.IsAbs(d.Temp) {
		t.Errorf("Temp = %q, want an absolute path", d.Temp)
	}
	assertPrivateDir(t, d.Temp)
}

func TestSuffixEmptyWithoutCache(t *testing.T) {
	if got := (Dirs{Temp: "/x/omac-sandbox-tmp-1"}).Suffix(); got != "" {
		t.Errorf("Suffix() = %q, want empty without a cache directory", got)
	}
	Dirs{}.Remove()
}
