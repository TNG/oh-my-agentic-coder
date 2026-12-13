package microvm

import (
	"strings"
	"sync"
	"testing"
)

func TestDenialFilterSeparatesDenialsFromOtherOutput(t *testing.T) {
	var out strings.Builder
	var mu sync.Mutex
	var got []Denial
	f := &DenialFilter{Out: &out, Report: func(d Denial) {
		mu.Lock()
		got = append(got, d)
		mu.Unlock()
	}}
	w := f.ForChild()
	line := DenialLine(Denial{Path: "/w/.env", Write: true})
	// Split mid-line, as a pipe read may.
	w.Write([]byte("warning: slow\n"))
	w.Write(line[:10])
	w.Write(append(line[10:], "tail without newline"...))
	w.Close()

	if out.String() != "warning: slow\ntail without newline" {
		t.Fatalf("passed on %q", out.String())
	}
	if len(got) != 1 || got[0] != (Denial{Path: "/w/.env", Write: true}) {
		t.Fatalf("reported %+v", got)
	}
}

func TestDenialFilterReportsEachDenialOnceAndCaps(t *testing.T) {
	n := 0
	f := &DenialFilter{Out: &strings.Builder{}, Report: func(Denial) { n++ }, Limit: 2}
	w := f.ForChild()
	for _, p := range []string{"/a", "/a", "/b", "/c"} {
		w.Write(DenialLine(Denial{Path: p}))
	}
	if n != 2 {
		t.Fatalf("reported %d denials, want 2 (/a once, /b, then the cap)", n)
	}
}

func TestDenialFilterPassesForgedLinesOnAsText(t *testing.T) {
	var out strings.Builder
	f := &DenialFilter{Out: &out, Report: func(d Denial) { t.Fatalf("reported %+v", d) }}
	w := f.ForChild()
	w.Write([]byte(denialPrefix + "not json\n"))
	if !strings.Contains(out.String(), "not json") {
		t.Fatalf("output %q", out.String())
	}
}
