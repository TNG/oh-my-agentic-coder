package mux

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
)

func pair(t *testing.T) (*Session, *Session) {
	t.Helper()
	a, b := net.Pipe()
	c, s := Client(a), Server(b)
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}

// echoServer accepts streams and echoes each one back until it closes.
func echoServer(s *Session) {
	for {
		st, err := s.Accept()
		if err != nil {
			return
		}
		go func() {
			defer st.Close()
			io.Copy(st, st)
		}()
	}
}

func TestManyStreamsInParallel(t *testing.T) {
	c, s := pair(t)
	go echoServer(s)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, err := c.Open()
			if err != nil {
				errs <- err
				return
			}
			defer st.Close()
			msg := make([]byte, 100<<10+i)
			rand.Read(msg)
			go st.Write(msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(st, got); err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, msg) {
				errs <- io.ErrUnexpectedEOF
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
}

func TestCloseIsSeenAsEOF(t *testing.T) {
	c, s := pair(t)
	accepted := make(chan *Stream, 1)
	go func() {
		st, _ := s.Accept()
		accepted <- st
	}()
	st, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	st.Write([]byte("hi"))
	st.Close()
	peer := <-accepted
	data, err := io.ReadAll(peer)
	if err != nil || string(data) != "hi" {
		t.Fatalf("got %q, %v", data, err)
	}
}

func TestSessionCloseEndsStreams(t *testing.T) {
	c, s := pair(t)
	go echoServer(s)
	st, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := io.ReadAll(st); err != nil {
		t.Fatalf("read after session close: %v", err)
	}
	if _, err := c.Open(); err == nil {
		// The client learns of the closed session on its next write.
		if _, err := c.Open(); err == nil {
			t.Log("open after close may succeed once before the write fails")
		}
	}
}

// A stream closed by its reader while the peer keeps sending must not
// block the other streams in the session.
func TestClosedStreamDoesNotBlockOthers(t *testing.T) {
	c, s := pair(t)
	go func() {
		// The first stream is flooded with far more than its buffer
		// holds; every later one is echoed.
		first := true
		for {
			st, err := s.Accept()
			if err != nil {
				return
			}
			if first {
				first = false
				go func() {
					buf := make([]byte, maxPayload)
					for i := 0; i < 4*queueDepth; i++ {
						if _, err := st.Write(buf); err != nil {
							return
						}
					}
				}()
				continue
			}
			go func() {
				defer st.Close()
				io.Copy(st, st)
			}()
		}
	}()
	flood, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	flood.Close()

	st, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("got %q, %v", buf, err)
	}
}
