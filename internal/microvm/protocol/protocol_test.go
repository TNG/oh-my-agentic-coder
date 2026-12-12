package protocol

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestPortServices(t *testing.T) {
	if n, ok := ParseOpenPortService(OpenPortService(3000)); !ok || n != 3000 {
		t.Fatalf("round trip: %d %v", n, ok)
	}
	if n, ok := ParseForwardService(ForwardService(4096)); !ok || n != 4096 {
		t.Fatalf("round trip: %d %v", n, ok)
	}
	for _, bad := range []string{"port/", "port/0", "port/65536", "port/80x", "port/080", "port/-1", "forward/22", "proxy"} {
		if _, ok := ParseOpenPortService(bad); ok {
			t.Errorf("ParseOpenPortService(%q) accepted", bad)
		}
	}
}

type rw struct {
	io.Reader
	io.Writer
}

func TestConnRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	c := NewConn(rw{&buf, &buf})
	want := Message{Type: TypeStart, Start: &Start{Argv: []string{"opencode"}, TTY: true, Rows: 40, Cols: 120}}
	if err := c.Send(want); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(Message{Type: TypeExit, Code: 3}); err != nil {
		t.Fatal(err)
	}
	got, err := c.Receive()
	if err != nil || got.Type != TypeStart || got.Start.Argv[0] != "opencode" || got.Start.Cols != 120 {
		t.Fatalf("got %+v, %v", got, err)
	}
	got, err = c.Receive()
	if err != nil || got.Type != TypeExit || got.Code != 3 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := c.Receive(); err != io.EOF {
		t.Fatalf("at end: %v", err)
	}
}

func TestConnRejectsOversizedMessage(t *testing.T) {
	c := NewConn(rw{strings.NewReader(strings.Repeat("x", maxLine+10) + "\n"), io.Discard})
	if _, err := c.Receive(); err == nil {
		t.Fatal("oversized message accepted")
	}
}
