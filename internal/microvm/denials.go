package microvm

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"
)

// The confined file server cannot reach the audit log, so it reports each
// denial as one line on its stderr, and the host turns it into an audit
// event:
//
//	omac-fs-denied {"path":"/Users/me/app/.env","write":false}
const denialPrefix = "omac-fs-denied "

// Denial is one file-server request the policy refused.
type Denial struct {
	Path  string `json:"path"`
	Write bool   `json:"write"`
}

// DenialLine is the stderr line reporting d.
func DenialLine(d Denial) []byte {
	b, _ := json.Marshal(d)
	return append(append([]byte(denialPrefix), b...), '\n')
}

func parseDenialLine(line []byte) (Denial, bool) {
	rest, ok := bytes.CutPrefix(line, []byte(denialPrefix))
	if !ok {
		return Denial{}, false
	}
	var d Denial
	if json.Unmarshal(rest, &d) != nil || d.Path == "" {
		return Denial{}, false
	}
	return d, true
}

// ChildStderr gives each file-server child its own stderr writer, so
// lines from concurrent children never interleave.
type ChildStderr interface {
	ForChild() io.WriteCloser
}

// DenialFilter passes the file servers' stderr on to Out, except denial
// lines, which go to Report. Each distinct denial is reported once, and
// at most Limit in total (0: 1000), so a guest cannot flood the audit
// log by repeating a refused request.
type DenialFilter struct {
	Out    io.Writer
	Report func(Denial)
	Limit  int

	mu   sync.Mutex
	seen map[Denial]bool
}

func (f *DenialFilter) ForChild() io.WriteCloser { return &denialLines{f: f} }

// Write handles output that does not come from a child (one whole
// message per call).
func (f *DenialFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Out.Write(p)
}

func (f *DenialFilter) line(line []byte) {
	if d, ok := parseDenialLine(line); ok {
		f.report(d)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Out.Write(line)
}

func (f *DenialFilter) report(d Denial) {
	limit := f.Limit
	if limit == 0 {
		limit = 1000
	}
	f.mu.Lock()
	if f.seen == nil {
		f.seen = map[Denial]bool{}
	}
	if f.seen[d] || len(f.seen) >= limit {
		f.mu.Unlock()
		return
	}
	f.seen[d] = true
	f.mu.Unlock()
	if f.Report != nil {
		f.Report(d)
	}
}

// maxLine bounds a buffered partial line; longer output is passed on
// without looking for denials.
const maxLine = 64 << 10

type denialLines struct {
	f   *DenialFilter
	buf []byte
}

func (w *denialLines) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		w.f.line(w.buf[:i+1])
		w.buf = w.buf[i+1:]
	}
	if len(w.buf) > maxLine {
		w.f.line(w.buf)
		w.buf = nil
	}
	return len(p), nil
}

func (w *denialLines) Close() error {
	if len(w.buf) > 0 {
		w.f.line(w.buf)
		w.buf = nil
	}
	return nil
}
