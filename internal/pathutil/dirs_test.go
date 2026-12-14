package pathutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestStateAndCacheDirDefaultBelowHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")

	for _, test := range []struct {
		name string
		got  func() (string, error)
		want string
	}{
		{"StateDir", StateDir, filepath.Join(home, ".local", "state", "omac")},
		{"CacheDir", CacheDir, filepath.Join(home, ".cache", "omac")},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.got()
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("%s() = %q, want %q", test.name, got, test.want)
			}
		})
	}
}

func TestStateAndCacheDirFollowAbsoluteVariable(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, test := range []struct {
		name string
		env  string
		got  func() (string, error)
	}{
		{"StateDir", "XDG_STATE_HOME", StateDir},
		{"CacheDir", "XDG_CACHE_HOME", CacheDir},
	} {
		t.Run(test.name, func(t *testing.T) {
			xdg := t.TempDir()
			t.Setenv(test.env, xdg)

			got, err := test.got()
			if err != nil {
				t.Fatal(err)
			}
			if want := filepath.Join(xdg, "omac"); got != want {
				t.Fatalf("%s() = %q, want %q", test.name, got, want)
			}
		})
	}
}

func TestStateAndCacheDirRejectRelativeVariable(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, test := range []struct {
		name  string
		env   string
		value string
		got   func() (string, error)
	}{
		{"StateDir", "XDG_STATE_HOME", "state", StateDir},
		{"CacheDir", "XDG_CACHE_HOME", "cache/dir", CacheDir},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.env, test.value)

			_, err := test.got()

			var relErr *RelativeXDGPathError
			if !errors.As(err, &relErr) || relErr.Var != test.env || relErr.Value != test.value {
				t.Fatalf("%s() error = %v, want *RelativeXDGPathError for %s=%q", test.name, err, test.env, test.value)
			}
		})
	}
}

func TestStateAndCacheDirFailWithoutHomeAndVariable(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")

	for _, test := range []struct {
		name string
		got  func() (string, error)
	}{
		{"StateDir", StateDir},
		{"CacheDir", CacheDir},
	} {
		t.Run(test.name, func(t *testing.T) {
			if dir, err := test.got(); err == nil {
				t.Fatalf("%s() = %q, want an error", test.name, dir)
			}
		})
	}
}

// LegacyCacheDir distinguishes a real pre-redirect leftover from the
// current root spelled differently: only a redirect to another location
// makes the home default legacy.
func TestLegacyCacheDir(t *testing.T) {
	t.Run("default root is not legacy", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CACHE_HOME", "")
		if got := LegacyCacheDir(); got != "" {
			t.Fatalf("LegacyCacheDir() = %q, want empty when both spellings name the default root", got)
		}
	})

	t.Run("home cache dir when the variable redirects elsewhere", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		if want := filepath.Join(home, ".cache", "omac"); LegacyCacheDir() != want {
			t.Fatalf("LegacyCacheDir() = %q, want %q", LegacyCacheDir(), want)
		}
	})

	t.Run("symlinked spelling of the same root is not legacy", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		if err := os.MkdirAll(filepath.Join(home, ".cache"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(home, ".cache"), filepath.Join(home, "cache-link")); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache-link"))
		if got := LegacyCacheDir(); got != "" {
			t.Fatalf("LegacyCacheDir() = %q, want empty when the link resolves to the home cache", got)
		}
	})

	t.Run("case-variant spelling of the same root is not legacy", func(t *testing.T) {
		if runtime.GOOS != "darwin" {
			t.Skip("default macOS volumes are case-insensitive; other platforms are not")
		}
		tmp := t.TempDir()
		home := filepath.Join(tmp, "OmacHome")
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		aliased := filepath.Join(tmp, "omacHome")
		if info, err := os.Stat(aliased); err != nil || !info.IsDir() {
			t.Skipf("volume is case-sensitive: %s does not name %s", aliased, home)
		}
		t.Setenv("HOME", home)
		// Both spellings must stat, so the dev+ino identity — not the
		// spelling — decides: Canonical keeps the case and cannot see
		// that both name the same root.
		if err := os.MkdirAll(filepath.Join(aliased, ".cache", "omac"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CACHE_HOME", filepath.Join(aliased, ".cache"))
		if got := LegacyCacheDir(); got != "" {
			t.Fatalf("LegacyCacheDir() = %q, want empty when the case variant names the same root", got)
		}
	})
}

// With the variables unset, the home-only spellings must resolve to the
// same directories their XDG-aware twins do — `omac diagnose`'s
// pre-redirect pointer relies on the state pair being one path.
func TestHomeDirsMatchXDGTwinsWhenUnset(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")

	state, err := StateDir()
	if err != nil {
		t.Fatal(err)
	}
	homeState, err := HomeStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if homeState != state {
		t.Errorf("HomeStateDir() = %q, want StateDir() = %q", homeState, state)
	}
	cache, err := CacheDir()
	if err != nil {
		t.Fatal(err)
	}
	homeCache, err := homeJoin(cacheHomeElems...)
	if err != nil {
		t.Fatal(err)
	}
	if homeCache != cache {
		t.Errorf("home cache dir = %q, want CacheDir() = %q", homeCache, cache)
	}
}
