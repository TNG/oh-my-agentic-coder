//go:build linux

package main

import (
	"fmt"
	"os"
	"sync"
	"time"
)

const scratchDisk = "/dev/vda"

// diskLoad writes and reads the raw scratch disk from several goroutines,
// each in its own region, announcing each scenario before it starts.
func diskLoad() {
	for _, workers := range []int{1, 4, 16} {
		name := fmt.Sprintf("disk-load-%dx256MiB", workers)
		report(name, "start")
		start := time.Now()
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				if err := diskRegion(int64(w)*(256<<20), 256<<20); err != nil {
					errs <- err
				}
			}(w)
		}
		wg.Wait()
		close(errs)
		if err := <-errs; err != nil {
			report(name, "FAIL %v", err)
			continue
		}
		total := float64(workers * 256)
		el := time.Since(start)
		report(name, "ok %.0f MiB written and read in %v (%.0f MiB/s)", total, el.Round(time.Millisecond), 2*total/el.Seconds())
	}
}

func diskRegion(offset, size int64) error {
	f, err := os.OpenFile(scratchDisk, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	for i := range buf {
		buf[i] = byte(i)
	}
	for o := int64(0); o < size; o += int64(len(buf)) {
		if _, err := f.WriteAt(buf, offset+o); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	for o := int64(0); o < size; o += int64(len(buf)) {
		if _, err := f.ReadAt(buf, offset+o); err != nil {
			return err
		}
	}
	return nil
}

// mixLoad runs the disk and vsock loads at the same time.
func mixLoad() {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); diskLoad() }()
	go func() { defer wg.Done(); load() }()
	wg.Wait()
}
