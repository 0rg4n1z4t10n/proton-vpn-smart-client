package main

import (
	"strings"

	"golang.org/x/sys/unix"
)

// findTunFD finds the utun control socket NetworkExtension opened for this
// process, the way WireGuard's Apple app does.
func findTunFD() (int, error) {
	const sysprotoControl, utunOptIfname = 2, 2
	for fd := 0; fd < 1024; fd++ {
		name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
		if err == nil && strings.HasPrefix(name, "utun") {
			return fd, nil
		}
	}
	return -1, errNoTun
}
