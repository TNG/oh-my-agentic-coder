//go:build linux

package main

import (
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// load streams data both ways over vsock to the host's echo port, with
// growing parallelism, to find what makes the host's virtualization
// service crash. Each scenario is announced before it starts, so the last
// "start" line on the console names the one that crashed.
func load() {
	scenarios := []struct {
		conns int
		bytes int
	}{
		{1, 256 << 20},
		{4, 64 << 20},
		{16, 16 << 20},
		{64, 4 << 20},
		{128, 2 << 20},
	}
	for _, sc := range scenarios {
		name := fmt.Sprintf("vsock-load-%dx%dMiB", sc.conns, sc.bytes>>20)
		report(name, "start")
		start := time.Now()
		var wg sync.WaitGroup
		errs := make(chan error, sc.conns)
		for i := 0; i < sc.conns; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := echoStream(sc.bytes); err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		elapsed := time.Since(start)
		total := float64(sc.conns*sc.bytes) / (1 << 20)
		if err := <-errs; err != nil {
			report(name, "FAIL %v", err)
			continue
		}
		report(name, "ok %.0f MiB each way in %v (%.0f MiB/s)", total, elapsed.Round(time.Millisecond), total/elapsed.Seconds())
	}
}

// echoStream writes n bytes to the echo port while reading them back.
func echoStream(n int) error {
	fd, err := vsockDial(echoPort)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	werr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for sent := 0; sent < n; {
			chunk := min(len(buf), n-sent)
			w, err := unix.Write(fd, buf[:chunk])
			if err != nil {
				werr <- err
				return
			}
			sent += w
		}
		werr <- nil
	}()
	buf := make([]byte, 64<<10)
	for got := 0; got < n; {
		r, err := unix.Read(fd, buf)
		if err != nil {
			return err
		}
		if r == 0 {
			return fmt.Errorf("closed after %d of %d bytes", got, n)
		}
		got += r
	}
	return <-werr
}
