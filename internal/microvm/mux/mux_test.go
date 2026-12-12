package mux

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func pair(t *testing.T) (*Session, *Session) {
	t.Helper()
	a, b := net.Pipe()
	c, s := Client(a), Server(b)
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}

// serve accepts streams on s and hands each to handle.
func serve(s *Session, handle func(*Stream)) {
	go func() {
		for {
			st, err := s.Accept()
			if err != nil {
				return
			}
			go handle(st)
		}
	}()
}

func echo(st *Stream) {
	defer st.Close()
	io.Copy(st, st)
}

func TestManyStreamsBothDirections(t *testing.T) {
	c, s := pair(t)
	serve(s, echo)
	serve(c, echo)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		opener := c
		if i%2 == 1 {
			opener = s // both sides open streams
		}
		wg.Add(1)
		go func(i int, opener *Session) {
			defer wg.Done()
			st, err := opener.Open("echo")
			if err != nil {
				errs <- err
				return
			}
			defer st.Close()
			msg := make([]byte, 3*Window+i)
			rand.Read(msg)
			go st.Write(msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(st, got); err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, msg) {
				errs <- errors.New("echoed data differs")
			}
		}(i, opener)
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
}

func TestServiceNameReachesPeer(t *testing.T) {
	c, s := pair(t)
	got := make(chan string, 1)
	serve(s, func(st *Stream) { got <- st.Service(); st.Close() })
	if _, err := c.Open("facade"); err != nil {
		t.Fatal(err)
	}
	if name := <-got; name != "facade" {
		t.Fatalf("service = %q", name)
	}
	if _, err := c.Open(""); err == nil {
		t.Fatal("empty service name accepted")
	}
}

// A stream whose reader stops must not hold up the others, and its sender
// must stop at the window instead of filling memory.
func TestSlowReaderBlocksOnlyItsStream(t *testing.T) {
	c, s := pair(t)
	stuck := make(chan *Stream, 1)
	first := true
	var mu sync.Mutex
	serve(s, func(st *Stream) {
		mu.Lock()
		isFirst := first
		first = false
		mu.Unlock()
		if isFirst {
			stuck <- st // never read
			return
		}
		echo(st)
	})

	flood, err := c.Open("flood")
	if err != nil {
		t.Fatal(err)
	}
	wrote := make(chan int, 1)
	go func() {
		n, _ := flood.Write(make([]byte, 4*Window))
		wrote <- n
	}()
	<-stuck

	st, err := c.Open("echo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("other stream: %q, %v", buf, err)
	}

	select {
	case n := <-wrote:
		t.Fatalf("writer finished %d bytes although nobody reads", n)
	case <-time.After(100 * time.Millisecond):
	}
	flood.Close()
	if n := <-wrote; n > Window {
		t.Fatalf("writer sent %d bytes, more than the window", n)
	}
}

func TestCloseDeliversDataThenEOF(t *testing.T) {
	c, s := pair(t)
	accepted := make(chan *Stream, 1)
	serve(s, func(st *Stream) { accepted <- st })
	st, err := c.Open("x")
	if err != nil {
		t.Fatal(err)
	}
	st.Write([]byte("hello"))
	st.Close()
	data, err := io.ReadAll(<-accepted)
	if err != nil || string(data) != "hello" {
		t.Fatalf("got %q, %v", data, err)
	}
	if _, err := st.Write([]byte("more")); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

func TestSessionCloseEndsStreams(t *testing.T) {
	c, s := pair(t)
	accepted := make(chan *Stream, 1)
	serve(s, func(st *Stream) { accepted <- st })
	st, err := c.Open("x")
	if err != nil {
		t.Fatal(err)
	}
	<-accepted
	s.Close()
	if _, err := io.ReadAll(st); err != nil {
		t.Fatalf("read after the peer's session closed: %v", err)
	}
	<-c.Done()
	if _, err := c.Open("y"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("open on a closed session: %v", err)
	}
}

func rawFrame(id uint32, typ byte, payload []byte) []byte {
	var h [headerSize]byte
	binary.BigEndian.PutUint32(h[0:4], id)
	h[4] = typ
	binary.BigEndian.PutUint32(h[5:9], uint32(len(payload)))
	return append(h[:], payload...)
}

// A peer that opens a stream ID that is not its to open, or ignores the
// window, ends the session instead of corrupting it.
func TestMisbehavingPeerEndsSession(t *testing.T) {
	cases := map[string][][]byte{
		"wrong ID parity": {rawFrame(2, frameOpen, []byte("x"))},
		"window exceeded": {
			rawFrame(1, frameOpen, []byte("x")),
			rawFrame(1, frameData, make([]byte, maxPayload)),
		},
		"unknown frame": {rawFrame(1, 9, nil)},
	}
	for name, frames := range cases {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			s := Server(b) // peer is the client: odd IDs
			defer s.Close()
			go func() {
				for _, f := range frames {
					if _, err := a.Write(f); err != nil {
						return
					}
				}
				if name == "window exceeded" {
					for i := 0; i < Window/maxPayload; i++ {
						if _, err := a.Write(rawFrame(1, frameData, make([]byte, maxPayload))); err != nil {
							return
						}
					}
				}
			}()
			select {
			case <-s.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("session survived a misbehaving peer")
			}
		})
	}
}
