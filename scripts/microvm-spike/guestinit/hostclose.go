//go:build linux

package main

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Ports where the host side ends connections first, in different ways
// (served by vzboot).
const (
	hostCloseAfterRead  = 1026 // host reads 4 KiB, then closes; the guest keeps writing
	hostCloseAfterWrite = 1027 // host writes 64 KiB, then closes; the guest reads late
	hostHalfClose       = 1028 // host writes 64 KiB, shuts down its sending side, reads to EOF
	hostStreams         = 1029 // host writes until the guest goes away
	hostReadsSlowly     = 1031 // host reads 4 KiB at a time with pauses
)

// hostClose opens many connections to each port. Errors in the guest are
// expected (the host closed); what matters is whether the VM survives.
// Each scenario is announced before it starts.
func hostClose() {
	scenarios := []struct {
		name string
		port uint32
		run  func(fd int) error
	}{
		{"host-closes-while-guest-writes", hostCloseAfterRead, guestKeepsWriting},
		{"host-closes-before-guest-reads", hostCloseAfterWrite, guestReadsLate},
		{"host-half-closes", hostHalfClose, guestReadsThenWrites},
		{"guest-closes-while-host-writes", hostStreams, guestReadsALittle},
		{"small-messages", echoPort, guestChatters},
		{"guest-reads-slowly", hostStreams, guestReadsSlowly},
		{"host-reads-slowly", hostReadsSlowly, guestWritesMuch},
	}
	for _, sc := range scenarios {
		report(sc.name, "start")
		const total, workers = 200, 16
		var ok, failed atomic.Int64
		var firstErr atomic.Value
		var next atomic.Int64
		var wg sync.WaitGroup
		start := time.Now()
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for next.Add(1) <= total {
					fd, err := vsockDial(sc.port)
					if err == nil {
						err = sc.run(fd)
						unix.Close(fd)
					}
					if err != nil {
						failed.Add(1)
						firstErr.CompareAndSwap(nil, errnoName(err))
					} else {
						ok.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		msg := fmt.Sprintf("survived %d connections (%d without error) in %v", total, ok.Load(), time.Since(start).Round(time.Millisecond))
		if e := firstErr.Load(); e != nil {
			msg += fmt.Sprintf(", guest errors as expected, first: %v", e)
		}
		report(sc.name, "%s", msg)
	}
	idleConnections()
}

// idleConnections keeps 32 connections open and idle for 5 s, then uses
// and closes them, like an HTTP client's keep-alive pool.
func idleConnections() {
	report("idle-connections", "start")
	var fds []int
	for i := 0; i < 32; i++ {
		fd, err := vsockDial(echoPort)
		if err != nil {
			report("idle-connections", "FAIL dial %s", errnoName(err))
			return
		}
		fds = append(fds, fd)
	}
	time.Sleep(5 * time.Second)
	failed := 0
	for _, fd := range fds {
		if err := echoRound(fd, 512); err != nil {
			failed++
		}
		unix.Close(fd)
	}
	report("idle-connections", "survived 32 connections idle for 5 s, %d failed afterwards", failed)
}

// guestReadsSlowly reads 4 MiB in 4 KiB pieces with pauses, so the host
// keeps running into a full buffer and has to wait (vsock flow control),
// as when npm unpacks while it downloads.
func guestReadsSlowly(fd int) error {
	buf := make([]byte, 4096)
	for got := 0; got < 4<<20; {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("closed after %d bytes", got)
		}
		got += n
		if (got/4096)%16 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	return nil
}

func guestWritesMuch(fd int) error {
	buf := make([]byte, 64<<10)
	for sent := 0; sent < 4<<20; sent += len(buf) {
		if _, err := unix.Write(fd, buf); err != nil {
			return err
		}
	}
	return nil
}

func guestReadsALittle(fd int) error {
	_, err := unix.Read(fd, make([]byte, 4096))
	return err
}

// guestChatters exchanges 200 small messages of varying size, like a TLS
// handshake followed by small requests.
func guestChatters(fd int) error {
	for i := 0; i < 200; i++ {
		if err := echoRound(fd, 1+(i*37)%1500); err != nil {
			return err
		}
	}
	return nil
}

func echoRound(fd, size int) error {
	msg := make([]byte, size)
	if _, err := unix.Write(fd, msg); err != nil {
		return err
	}
	for got := 0; got < size; {
		n, err := unix.Read(fd, msg[got:])
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("closed after %d of %d bytes", got, size)
		}
		got += n
	}
	return nil
}

func guestKeepsWriting(fd int) error {
	buf := make([]byte, 64<<10)
	for i := 0; i < 16; i++ {
		if _, err := unix.Write(fd, buf); err != nil {
			return err
		}
	}
	return nil
}

func guestReadsLate(fd int) error {
	time.Sleep(20 * time.Millisecond)
	buf := make([]byte, 64<<10)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return err
		}
		if n == 0 {
			_, err := unix.Write(fd, []byte("late"))
			return err
		}
	}
}

func guestReadsThenWrites(fd int) error {
	buf := make([]byte, 64<<10)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
	}
	_, err := unix.Write(fd, buf[:4096])
	return err
}
