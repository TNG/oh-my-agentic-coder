package fsserver

import (
	"strings"
	"testing"
)

func TestDebugLogPrintsOnlyUnexpectedErrors(t *testing.T) {
	var out strings.Builder
	l := newDebugLog(&out)
	l.Printf("recv [r %p] [Tag %06d] %s", &out, 1, "Twalk{FID: 1, newFID: 2, Names: [.env]}")
	l.Printf("send [w %p] [Tag %06d] %s", &out, 1, "Rlerror{Error: 13}")
	l.Printf("recv [r %p] [Tag %06d] %s", &out, 2, "Treaddir{DirectoryFID: 7, Offset: 0, Count: 4096}")
	l.Printf("send [w %p] [Tag %06d] %s", &out, 2, "Rlerror{Error: 9}")
	l.Printf("recv [r %p] [Tag %06d] %s", &out, 3, "Tlopen{FID: 7, Flags: ReadOnly}")
	l.Printf("send [w %p] [Tag %06d] %s", &out, 3, "Rlopen{...}")
	got := out.String()
	if strings.Contains(got, ".env") && strings.Contains(got, "errno 13") {
		t.Errorf("expected denial was logged:\n%s", got)
	}
	if !strings.Contains(got, "Treaddir{DirectoryFID: 7, Offset: 0, Count: 4096} -> errno 9") {
		t.Errorf("EBADF not logged with its request:\n%s", got)
	}
	if !strings.Contains(got, "requests before the first EBADF") {
		t.Errorf("no history on first EBADF:\n%s", got)
	}
}
