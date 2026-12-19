package engine

import (
	"strings"
	"testing"
)

func TestLogRingSince(t *testing.T) {
	l := NewLogRing(3, nil)
	lines, next := l.Since(0)
	if len(lines) != 0 || next != 0 {
		t.Fatalf("empty ring: %v %d", lines, next)
	}
	for _, s := range []string{"a", "b"} {
		l.Logf("%s", s)
	}
	if lines, next = l.Since(0); len(lines) != 2 || next != 2 || !strings.HasSuffix(lines[1], " b") {
		t.Fatalf("two lines: %v %d", lines, next)
	}
	for _, s := range []string{"c", "d", "e"} {
		l.Logf("%s", s)
	}
	// Lines 0 and 1 left the ring; asking for them gives the kept ones.
	if lines, next = l.Since(0); len(lines) != 3 || next != 5 || !strings.HasSuffix(lines[0], " c") {
		t.Fatalf("after wrap: %v %d", lines, next)
	}
	if lines, next = l.Since(4); len(lines) != 1 || !strings.HasSuffix(lines[0], " e") || next != 5 {
		t.Fatalf("since 4: %v %d", lines, next)
	}
	if lines, _ = l.Since(5); len(lines) != 0 {
		t.Fatalf("nothing new: %v", lines)
	}
}
