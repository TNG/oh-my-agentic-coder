// Package mux carries many byte streams over one connection. The microVM
// spike uses it to send all proxy connections over a single long-lived
// vsock connection instead of one vsock connection each.
//
// Frames are a 4-byte stream ID, a 1-byte type and a 4-byte length,
// followed by the payload. There is no per-stream flow control: a stream
// whose reader falls behind holds up the others. Spike only.
package mux

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const (
	frameOpen  = 0
	frameData  = 1
	frameClose = 2

	headerSize = 9
	maxPayload = 32 << 10
	queueDepth = 256
)

// ErrSessionClosed is returned once the underlying connection is gone.
var ErrSessionClosed = errors.New("mux: session closed")

// Session multiplexes streams over conn. One side opens streams (Client),
// the other accepts them (Server).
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

// Client returns a session that opens streams.
func Client(conn io.ReadWriteCloser) *Session { return newSession(conn, 1) }

// Server returns a session that accepts streams.
func Server(conn io.ReadWriteCloser) *Session { return newSession(conn, 2) }

func newSession(conn io.ReadWriteCloser, firstID uint32) *Session {
	s := &Session{
		conn:    conn,
		streams: map[uint32]*Stream{},
		nextID:  firstID,
		accept:  make(chan *Stream, queueDepth),
		closed:  make(chan struct{}),
	}
	go s.readLoop()
	return s
}

// Open starts a new stream.
func (s *Session) Open() (*Stream, error) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return nil, s.err
	}
	id := s.nextID
	s.nextID += 2
	st := s.newStreamLocked(id)
	s.mu.Unlock()
	if err := s.writeFrame(id, frameOpen, nil); err != nil {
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

// Close closes the session and every stream in it.
func (s *Session) Close() error {
	s.shutdown(ErrSessionClosed)
	return nil
}

func (s *Session) newStreamLocked(id uint32) *Stream {
	st := &Stream{
		s:         s,
		id:        id,
		in:        make(chan []byte, queueDepth),
		eof:       make(chan struct{}),
		localDone: make(chan struct{}),
	}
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
		return err
	}
	if len(payload) > 0 {
		if _, err := s.conn.Write(payload); err != nil {
			s.shutdown(err)
			return err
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
		switch typ {
		case frameOpen:
			s.mu.Lock()
			st := s.newStreamLocked(id)
			s.mu.Unlock()
			select {
			case s.accept <- st:
			case <-s.closed:
				return
			}
		case frameData:
			s.mu.Lock()
			st := s.streams[id]
			s.mu.Unlock()
			if st != nil {
				st.deliver(payload)
			}
		case frameClose:
			s.mu.Lock()
			st := s.streams[id]
			delete(s.streams, id)
			s.mu.Unlock()
			if st != nil {
				st.remoteClose()
			}
		}
	}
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
		st.remoteClose()
	}
}

// Stream is one byte stream within a session.
type Stream struct {
	s  *Session
	id uint32

	// in carries data from the peer. It is never closed; eof is closed
	// when the peer closes the stream, localDone when this side does, so
	// the session's read loop never blocks on a stream nobody reads.
	in        chan []byte
	eof       chan struct{}
	localDone chan struct{}

	readBuf []byte

	eofOnce   sync.Once
	closeOnce sync.Once
}

func (st *Stream) deliver(p []byte) {
	select {
	case st.in <- p:
	case <-st.localDone:
	case <-st.s.closed:
	}
}

func (st *Stream) remoteClose() {
	st.eofOnce.Do(func() { close(st.eof) })
}

// Read reads data the peer sent on this stream; io.EOF once the peer
// closed it and all its data has been read.
func (st *Stream) Read(p []byte) (int, error) {
	if len(st.readBuf) == 0 {
		select {
		case chunk := <-st.in:
			st.readBuf = chunk
		case <-st.eof:
			select {
			case chunk := <-st.in:
				st.readBuf = chunk
			default:
				return 0, io.EOF
			}
		}
	}
	n := copy(p, st.readBuf)
	st.readBuf = st.readBuf[n:]
	return n, nil
}

// Write sends p on this stream.
func (st *Stream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		select {
		case <-st.localDone:
			return written, io.ErrClosedPipe
		default:
		}
		chunk := p
		if len(chunk) > maxPayload {
			chunk = chunk[:maxPayload]
		}
		if err := st.s.writeFrame(st.id, frameData, chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// Close ends the stream in both directions.
func (st *Stream) Close() error {
	st.closeOnce.Do(func() {
		close(st.localDone)
		st.s.mu.Lock()
		delete(st.s.streams, st.id)
		st.s.mu.Unlock()
		st.remoteClose()
		_ = st.s.writeFrame(st.id, frameClose, nil)
	})
	return nil
}
