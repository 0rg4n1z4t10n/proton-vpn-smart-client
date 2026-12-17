package tunnel

import (
	"sync"
	"testing"
)

// TestLogf returns a Logf that writes to t until the test ends and then
// drops lines, since WireGuard's workers may log while shutting down.
func TestLogf(t testing.TB) Logf {
	var mu sync.Mutex
	done := false
	t.Cleanup(func() { mu.Lock(); done = true; mu.Unlock() })
	return func(f string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		if !done {
			t.Logf(f, a...)
		}
	}
}
