package fsserver

import (
	"strings"
	"testing"
)

func TestPolicyDenied(t *testing.T) {
	root := "/work"
	c := compilePolicy(Policy{
		Protected: []string{"/work/secret"},
		NameGlobs: []string{".env", "*.key"},
		Lifted:    []string{"/work/ok/.env"},
	})
	cases := []struct {
		rel  string
		want bool
	}{
		{"main.go", false},
		{".env", true},
		{"a/b/.env", true},
		{".env/inside", true},
		{".env.example", false},
		{"x.env", false},
		{"id.key", true},
		{"secret", true},
		{"secret/a/b", true},
		{"secretive", false},
		{"ok/.env", false},
		{"ok/.env/nested", false},
		{"other/ok/.env", true},
	}
	for _, tc := range cases {
		rel := splitRel(tc.rel)
		if got := c.denied(root, rel); got != tc.want {
			t.Errorf("denied(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

func TestPolicyFoldsCaseWhereTheDiskDoes(t *testing.T) {
	c := compilePolicy(Policy{NameGlobs: []string{".env"}, Protected: []string{"/work/Secret"}})
	for _, rel := range []string{".ENV", "secret/x"} {
		if got := c.denied("/work", splitRel(rel)); got != foldCase {
			t.Errorf("denied(%q) = %v, want %v", rel, got, foldCase)
		}
	}
}

func splitRel(rel string) []string { return strings.Split(rel, "/") }
