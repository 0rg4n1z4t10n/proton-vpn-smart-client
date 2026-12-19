package engine

import (
	"fmt"
	"sync"
	"time"
)

// LogRing keeps the last lines logged, for the app's log view.
type LogRing struct {
	mu    sync.Mutex
	lines []string
	next  int
	full  bool
	echo  func(string)
	// total counts every line ever added; a line's number is its place in
	// that count, so the app can ask only for lines it hasn't seen.
	total uint64
}

// NewLogRing keeps n lines and also passes each to echo, if set.
func NewLogRing(n int, echo func(string)) *LogRing {
	return &LogRing{lines: make([]string, n), echo: echo}
}

// Logf adds a line.
func (l *LogRing) Logf(format string, args ...any) {
	line := time.Now().Format("15:04:05.000 ") + fmt.Sprintf(format, args...)
	l.mu.Lock()
	l.lines[l.next] = line
	l.next = (l.next + 1) % len(l.lines)
	if l.next == 0 {
		l.full = true
	}
	l.total++
	l.mu.Unlock()
	if l.echo != nil {
		l.echo(line)
	}
}

// Lines returns the kept lines, oldest first.
func (l *LogRing) Lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.full {
		return append([]string(nil), l.lines[:l.next]...)
	}
	return append(append([]string(nil), l.lines[l.next:]...), l.lines[:l.next]...)
}

// Since returns the kept lines numbered from since on (the first line is
// number 0), oldest first, and the number the next line will get. Lines
// that already left the ring are skipped.
func (l *LogRing) Since(since uint64) ([]string, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := uint64(l.next)
	if l.full {
		kept = uint64(len(l.lines))
	}
	first := l.total - kept
	if since < first {
		since = first
	}
	if since >= l.total {
		return nil, l.total
	}
	out := make([]string, 0, l.total-since)
	for n := since; n < l.total; n++ {
		out = append(out, l.lines[n%uint64(len(l.lines))])
	}
	return out, l.total
}
