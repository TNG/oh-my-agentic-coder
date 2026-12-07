package pathutil

import (
	"errors"
	"path/filepath"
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
