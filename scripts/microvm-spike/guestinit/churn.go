//go:build linux

package main

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// churn opens and closes many short vsock connections to the host's echo
// port, the pattern npm produces through the proxy. A host runner that
// closes connection descriptors twice loses the VM under this load.
func churn() {
	const total, workers = 2000, 16
	var done, failed atomic.Int64
	var firstErr atomic.Value
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msg := make([]byte, 64)
			buf := make([]byte, 64)
			for done.Load()+failed.Load() < total {
				if err := echoOnce(msg, buf); err != nil {
					failed.Add(1)
					firstErr.CompareAndSwap(nil, err.Error())
					continue
				}
				if n := done.Add(1); n%500 == 0 {
					report("vsock-churn-progress", "%d connections", n)
				}
			}
		}()
	}
	wg.Wait()
	msg := fmt.Sprintf("%d connections ok, %d failed, %v", done.Load(), failed.Load(), time.Since(start).Round(time.Millisecond))
	if e := firstErr.Load(); e != nil {
		msg += fmt.Sprintf(", first error: %v", e)
	}
	report("vsock-churn", "%s", msg)
}

func echoOnce(msg, buf []byte) error {
	fd, err := vsockDial(echoPort)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, msg); err != nil {
		return err
	}
	for got := 0; got < len(buf); {
		n, err := unix.Read(fd, buf[got:])
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("closed after %d bytes", got)
		}
		got += n
	}
	return nil
}
