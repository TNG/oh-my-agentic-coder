// Package memnet is an in-memory network for tests: Listen registers an
// address, Dial connects to it with a pipe.
package memnet

import (
	"errors"
	"fmt"
	"net"
	"sync"
)

// ErrRefused is returned when nothing listens at the address.
var ErrRefused = errors.New("memnet: connection refused")

type Net struct {
	mu        sync.Mutex
	listeners map[string]*listener
}

func New() *Net { return &Net{listeners: map[string]*listener{}} }

type listener struct {
	addr  string
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	n     *Net
	key   string
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.n.mu.Lock()
		delete(l.n.listeners, l.key)
		l.n.mu.Unlock()
	})
	return nil
}

func (l *listener) Addr() net.Addr { return addr(l.addr) }

type addr string

func (a addr) Network() string { return "memnet" }
func (a addr) String() string  { return string(a) }

func (n *Net) Listen(network, address string) (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := network + " " + address
	if _, taken := n.listeners[key]; taken {
		return nil, fmt.Errorf("memnet: %s in use", key)
	}
	l := &listener{addr: address, conns: make(chan net.Conn), done: make(chan struct{}), n: n, key: key}
	n.listeners[key] = l
	return l, nil
}

func (n *Net) Dial(network, address string) (net.Conn, error) {
	n.mu.Lock()
	l := n.listeners[network+" "+address]
	n.mu.Unlock()
	if l == nil {
		return nil, ErrRefused
	}
	a, b := net.Pipe()
	select {
	case l.conns <- b:
		return a, nil
	case <-l.done:
		return nil, ErrRefused
	}
}
