package fsserver

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
	"sync"
)

// debugLog receives the 9P library's log of every request and response
// on one connection and prints only error responses, each with the
// request that caused it. On the first "bad file descriptor" it also
// prints the requests before it, which show what happened to the fid.
// Turned on with OMAC_FS_DEBUG=1; for diagnosis only.
type debugLog struct {
	out io.Writer

	mu       sync.Mutex
	pending  map[string]string // tag -> request
	recent   []string          // last requests, oldest first
	dumpedBF bool
}

const debugRecent = 64

var (
	logLineRE = regexp.MustCompile(`^(recv|send) \[[rw] [^\]]*\] \[Tag (\d+)\] (.*)$`)
	rlerrorRE = regexp.MustCompile(`^Rlerror\{Error: (\d+)\}$`)
)

// Errors that are part of normal operation and not worth a line.
var debugExpected = map[int]bool{
	2:  true, // ENOENT
	13: true, // EACCES (policy denials)
	17: true, // EEXIST
	39: true, // ENOTEMPTY
	61: true, // ENODATA (missing xattr)
	95: true, // EOPNOTSUPP (xattr)
}

func newDebugLog(out io.Writer) *debugLog {
	return &debugLog{out: out, pending: map[string]string{}}
}

func (l *debugLog) Printf(format string, v ...any) {
	line := fmt.Sprintf(format, v...)
	m := logLineRE.FindStringSubmatch(line)
	l.mu.Lock()
	defer l.mu.Unlock()
	if m == nil {
		fmt.Fprintln(l.out, "fsserver:", line)
		return
	}
	dir, tag, msg := m[1], m[2], m[3]
	if dir == "recv" {
		l.pending[tag] = msg
		l.recent = append(l.recent, msg)
		if len(l.recent) > debugRecent {
			l.recent = l.recent[1:]
		}
		return
	}
	req := l.pending[tag]
	delete(l.pending, tag)
	e := rlerrorRE.FindStringSubmatch(msg)
	if e == nil {
		return
	}
	code, _ := strconv.Atoi(e[1])
	if debugExpected[code] {
		return
	}
	fmt.Fprintf(l.out, "fsserver: %s -> errno %d\n", req, code)
	if code == 9 && !l.dumpedBF {
		l.dumpedBF = true
		fmt.Fprintln(l.out, "fsserver: requests before the first EBADF:")
		for _, r := range l.recent {
			fmt.Fprintln(l.out, "fsserver:   ", r)
		}
	}
}
