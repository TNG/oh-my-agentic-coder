package initramfs

import (
	"bytes"
	"strings"
	"testing"
)

func TestArchiveHoldsInitAndEndsWithTrailer(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, []byte("program")); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	if !strings.HasPrefix(s, "070701") || !strings.Contains(s, "init\x00") || !strings.Contains(s, "program") || !strings.Contains(s, "TRAILER!!!") {
		t.Fatalf("archive: %q", s)
	}
	if buf.Len()%4 != 0 {
		t.Fatalf("archive length %d is not 4-aligned", buf.Len())
	}
}
