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
