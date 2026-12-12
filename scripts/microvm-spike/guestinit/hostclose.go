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
