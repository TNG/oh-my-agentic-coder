// Package mux carries many byte streams over one connection, the single
// vsock connection between the microVM guest and the host. Each stream is
// opened for a named service; the receiving side decides what the name
// connects to, so a peer can never pick an address on the other side.
//
// Frames are a 4-byte stream ID, a 1-byte type and a 4-byte length,
// followed by the payload. Each stream has a receive window: a sender
// never has more than window bytes in flight, and the receiver grants
// more as its reader consumes data, so a slow reader holds up only its
// own stream.
package mux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	frameOpen   = 0 // payload: service name
	frameData   = 1
	frameClose  = 2
	frameWindow = 3 // payload: 4-byte window increment

	headerSize = 9
	maxPayload = 32 << 10
	// Window is the number of bytes a sender may have unacknowledged on
	// one stream.
	Window = 256 << 10
	// MaxServiceName bounds the service name in an open frame.
	MaxServiceName = 256
	acceptQueue    = 64
)

var (
	// ErrSessionClosed is returned once the underlying connection is gone.
	ErrSessionClosed = errors.New("mux: session closed")
	// ErrStreamClosed is returned for writes on a closed stream.
	ErrStreamClosed = errors.New("mux: stream closed")
)

// Session multiplexes streams over conn. Both sides may open and accept
// streams; the side created with Client uses odd stream IDs, the side
// created with Server even ones.
type Session struct {
	conn io.ReadWriteCloser

	writeMu sync.Mutex

	mu      sync.Mutex
	streams map[uint32]*Stream
	nextID  uint32
	accept  chan *Stream
	closed  chan struct{}
	err     error
}

// Client returns a session whose streams have odd IDs.
func Client(conn io.ReadWriteCloser) *Session { return newSession(conn, 1) }

// Server returns a session whose streams have even IDs.
func Server(conn io.ReadWriteCloser) *Session { return newSession(conn, 2) }

func newSession(conn io.ReadWriteCloser, firstID uint32) *Session {
	s := &Session{
		conn:    conn,
		streams: map[uint32]*Stream{},
		nextID:  firstID,
		accept:  make(chan *Stream, acceptQueue),
		closed:  make(chan struct{}),
	}
	go s.readLoop()
	return s
}

// Open starts a stream for service.
func (s *Session) Open(service string) (*Stream, error) {
	if service == "" || len(service) > MaxServiceName {
		return nil, fmt.Errorf("mux: invalid service name %q", service)
	}
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}
	id := s.nextID
	s.nextID += 2
	st := s.newStreamLocked(id, service)
	s.mu.Unlock()
	if err := s.writeFrame(id, frameOpen, []byte(service)); err != nil {
		return nil, err
	}
	return st, nil
}

// Accept waits for the peer to open a stream.
func (s *Session) Accept() (*Stream, error) {
	select {
	case st := <-s.accept:
		return st, nil
	case <-s.closed:
		return nil, ErrSessionClosed
	}
}

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} { return s.closed }

// Err returns why the session ended, or nil while it runs.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close ends the session and every stream in it.
func (s *Session) Close() error {
	s.shutdown(ErrSessionClosed)
	return nil
}

func (s *Session) newStreamLocked(id uint32, service string) *Stream {
	st := &Stream{s: s, id: id, service: service, sendWindow: Window}
	st.cond = sync.NewCond(&st.mu)
	s.streams[id] = st
	return st
}

func (s *Session) writeFrame(id uint32, typ byte, payload []byte) error {
	var h [headerSize]byte
	binary.BigEndian.PutUint32(h[0:4], id)
	h[4] = typ
	binary.BigEndian.PutUint32(h[5:9], uint32(len(payload)))
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	select {
	case <-s.closed:
		return ErrSessionClosed
	default:
	}
	if _, err := s.conn.Write(h[:]); err != nil {
		s.shutdown(err)
		return ErrSessionClosed
	}
	if len(payload) > 0 {
		if _, err := s.conn.Write(payload); err != nil {
			s.shutdown(err)
			return ErrSessionClosed
		}
	}
	return nil
}

func (s *Session) readLoop() {
	var h [headerSize]byte
	for {
		if _, err := io.ReadFull(s.conn, h[:]); err != nil {
			s.shutdown(err)
			return
		}
		id := binary.BigEndian.Uint32(h[0:4])
		typ := h[4]
		n := binary.BigEndian.Uint32(h[5:9])
		if n > maxPayload {
			s.shutdown(errors.New("mux: frame too large"))
			return
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(s.conn, payload); err != nil {
			s.shutdown(err)
			return
		}
		if err := s.handle(id, typ, payload); err != nil {
			s.shutdown(err)
			return
		}
	}
}

func (s *Session) handle(id uint32, typ byte, payload []byte) error {
	switch typ {
	case frameOpen:
		if len(payload) == 0 || len(payload) > MaxServiceName {
			return errors.New("mux: invalid service name")
		}
		s.mu.Lock()
		if _, exists := s.streams[id]; exists || id%2 == s.nextID%2 {
			s.mu.Unlock()
			return fmt.Errorf("mux: peer opened stream %d, which is not its to open", id)
		}
		st := s.newStreamLocked(id, string(payload))
		s.mu.Unlock()
		select {
		case s.accept <- st:
		default:
			// Nobody accepts: refuse instead of blocking every stream.
			st.Close()
		}
	case frameData:
		if st := s.stream(id); st != nil {
			return st.deliver(payload)
		}
	case frameClose:
		s.mu.Lock()
		st := s.streams[id]
		delete(s.streams, id)
		s.mu.Unlock()
		if st != nil {
			st.remoteClosed()
		}
	case frameWindow:
		if len(payload) != 4 {
			return errors.New("mux: invalid window frame")
		}
		if st := s.stream(id); st != nil {
			st.grow(binary.BigEndian.Uint32(payload))
		}
	default:
		return fmt.Errorf("mux: unknown frame type %d", typ)
	}
	return nil
}

func (s *Session) stream(id uint32) *Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

func (s *Session) shutdown(err error) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return
	}
	s.err = err
	close(s.closed)
	streams := s.streams
	s.streams = map[uint32]*Stream{}
	s.mu.Unlock()
	s.conn.Close()
	for _, st := range streams {
		st.remoteClosed()
	}
}

// Stream is one byte stream within a session. Read and Write may be used
// from different goroutines at the same time.
type Stream struct {
	s       *Session
	id      uint32
	service string

	mu   sync.Mutex
	cond *sync.Cond

	recvBuf     []byte
	recvPending int // bytes received but not yet acknowledged
	remoteDone  bool
	localDone   bool
	sendWindow  int
}

// Service is the name the stream was opened for.
func (st *Stream) Service() string { return st.service }

func (st *Stream) deliver(p []byte) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.localDone {
		return nil
	}
	if len(st.recvBuf)+len(p) > Window {
		return fmt.Errorf("mux: peer exceeded the window of stream %d", st.id)
	}
	st.recvBuf = append(st.recvBuf, p...)
	st.cond.Broadcast()
	return nil
}

func (st *Stream) grow(n uint32) {
	st.mu.Lock()
	st.sendWindow += int(n)
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) remoteClosed() {
	st.mu.Lock()
	st.remoteDone = true
	st.cond.Broadcast()
	st.mu.Unlock()
}

// Read reads data the peer sent; io.EOF once the peer closed the stream
// and its data has been read.
func (st *Stream) Read(p []byte) (int, error) {
	st.mu.Lock()
	for len(st.recvBuf) == 0 && !st.remoteDone && !st.localDone {
		st.cond.Wait()
	}
	if st.localDone {
		st.mu.Unlock()
		return 0, ErrStreamClosed
	}
	if len(st.recvBuf) == 0 {
		st.mu.Unlock()
		return 0, io.EOF
	}
	n := copy(p, st.recvBuf)
	st.recvBuf = st.recvBuf[n:]
	st.recvPending += n
	var grant uint32
	if st.recvPending >= Window/2 && !st.remoteDone {
		grant = uint32(st.recvPending)
		st.recvPending = 0
	}
	st.mu.Unlock()
	if grant > 0 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], grant)
		_ = st.s.writeFrame(st.id, frameWindow, b[:])
	}
	return n, nil
}

// Write sends p, waiting while the peer's window is full.
func (st *Stream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		st.mu.Lock()
		for st.sendWindow == 0 && !st.localDone && !st.remoteDone {
			st.cond.Wait()
		}
		if st.localDone || st.remoteDone {
			st.mu.Unlock()
			return written, ErrStreamClosed
		}
		n := min(len(p), maxPayload, st.sendWindow)
		st.sendWindow -= n
		st.mu.Unlock()
		if err := st.s.writeFrame(st.id, frameData, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// Close ends the stream in both directions.
func (st *Stream) Close() error {
	st.mu.Lock()
	if st.localDone {
		st.mu.Unlock()
		return nil
	}
	st.localDone = true
	st.recvBuf = nil
	st.cond.Broadcast()
	st.mu.Unlock()
	st.s.mu.Lock()
	delete(st.s.streams, st.id)
	st.s.mu.Unlock()
	return st.s.writeFrame(st.id, frameClose, nil)
}
