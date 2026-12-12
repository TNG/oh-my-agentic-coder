// Package bench is the file workload the microVM spike runs in every
// place it compares: on the host, through 9P, through virtio-fs and on
// tmpfs. Keeping one implementation makes the numbers comparable.
package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	smallFiles = 1000
	smallSize  = 1024
	bigSize    = 64 << 20
)

// Run creates, stats, lists, reads and removes 1000 small files in dir,
// split across workers goroutines. With one worker it also writes and
// reads one 64 MiB file. It returns one line of timings.
func Run(dir string, workers int) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	name := func(i int) string { return filepath.Join(dir, fmt.Sprintf("f%04d", i)) }
	small := make([]byte, smallSize)

	create, err := timed(workers, func(i int) error { return os.WriteFile(name(i), small, 0o644) })
	if err != nil {
		return "", fmt.Errorf("create: %w", err)
	}
	stat, err := timed(workers, func(i int) error { _, err := os.Lstat(name(i)); return err })
	if err != nil {
		return "", fmt.Errorf("stat: %w", err)
	}
	read, err := timed(workers, func(i int) error { _, err := os.ReadFile(name(i)); return err })
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	start := time.Now()
	if _, err := os.ReadDir(dir); err != nil {
		return "", fmt.Errorf("list: %w", err)
	}
	list := time.Since(start)
	remove, err := timed(workers, func(i int) error { return os.Remove(name(i)) })
	if err != nil {
		return "", fmt.Errorf("remove: %w", err)
	}

	line := fmt.Sprintf("workers=%d, %d small files: create %v, stat %v, read %v, list %v, remove %v",
		workers, smallFiles, ms(create), ms(stat), ms(read), ms(list), ms(remove))
	if workers == 1 {
		big := make([]byte, bigSize)
		path := filepath.Join(dir, "big")
		start = time.Now()
		if err := os.WriteFile(path, big, 0o644); err != nil {
			return "", fmt.Errorf("big write: %w", err)
		}
		write := time.Since(start)
		start = time.Now()
		if _, err := os.ReadFile(path); err != nil {
			return "", fmt.Errorf("big read: %w", err)
		}
		line += fmt.Sprintf("; 64 MiB write %v, read %v", ms(write), ms(time.Since(start)))
	}
	return line, nil
}

// timed runs op for every file index, spread over workers goroutines,
// and returns the wall time.
func timed(workers int, op func(i int) error) (time.Duration, error) {
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < smallFiles; i += workers {
				if err := op(i); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	return time.Since(start), <-errs
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000)
}
