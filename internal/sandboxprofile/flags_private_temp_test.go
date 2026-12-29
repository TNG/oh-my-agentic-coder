package sandboxprofile

import (
	"slices"
	"strings"
	"testing"
)

func TestParseFlagsPrivateTemp(t *testing.T) {
	const tmp, cache = "/t/omac-sandbox-tmp-1", "/c/omac-sandbox-tmp-1"

	accepted := map[string][]string{
		"pair":           {"--private-tmp", tmp, "--private-cache", cache, "--", "true"},
		"cache first":    {"--private-cache", cache, "--private-tmp", tmp, "--", "true"},
		"inline values":  {"--private-tmp=" + tmp, "--private-cache=" + cache, "--", "true"},
		"temp directory": {"--private-tmp", tmp, "--", "true"},
	}
	for name, args := range accepted {
		f, err := ParseFlags(args)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if f.PrivateTmp != tmp {
			t.Errorf("%s: PrivateTmp = %q, want %q", name, f.PrivateTmp, tmp)
		}
		if wantCache := slices.Contains(args, cache) || slices.Contains(args, "--private-cache="+cache); wantCache != (f.PrivateCache == cache) {
			t.Errorf("%s: PrivateCache = %q", name, f.PrivateCache)
		}
	}

	rejected := []struct {
		name string
		args []string
		want string
	}{
		{"cache without temp", []string{"--private-cache", cache, "--", "true"}, "--private-cache requires --private-tmp"},
		{"relative temp", []string{"--private-tmp", "rel", "--", "true"}, "--private-tmp"},
		{"relative cache", []string{"--private-tmp", tmp, "--private-cache", "rel", "--", "true"}, "--private-cache"},
		{"different names", []string{"--private-tmp", "/t/a", "--private-cache", "/c/b", "--", "true"}, "same directory name"},
	}
	for _, tc := range rejected {
		_, err := ParseFlags(tc.args)
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

// The wrapper folder and the xcrun cache rule are placed beside the temp
// directory, by its parent. An unclean path would put them inside it.
func TestParseFlagsCleansPrivateDirs(t *testing.T) {
	f, err := ParseFlags([]string{"--private-tmp", "/r/T/./name/", "--private-cache", "/r/C//name/", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if f.PrivateTmp != "/r/T/name" || f.PrivateCache != "/r/C/name" {
		t.Errorf("PrivateTmp = %q, PrivateCache = %q; want the cleaned paths /r/T/name and /r/C/name", f.PrivateTmp, f.PrivateCache)
	}
}

func TestMergeGrantsPrivateDirs(t *testing.T) {
	flags := &Flags{PrivateTmp: "/t/n", PrivateCache: "/c/n"}

	merged, _ := Merge(&Profile{Filesystem: Filesystem{Allow: []string{"/work"}}}, flags)

	for _, want := range []string{"/work", "/t/n", "/c/n"} {
		if !slices.Contains(merged.Filesystem.Allow, want) {
			t.Errorf("Filesystem.Allow = %v, want it to contain %s", merged.Filesystem.Allow, want)
		}
	}
	if len(merged.Filesystem.Read)+len(merged.Filesystem.Write) != 0 {
		t.Errorf("private directories leaked into read or write lists: %v %v", merged.Filesystem.Read, merged.Filesystem.Write)
	}
}
