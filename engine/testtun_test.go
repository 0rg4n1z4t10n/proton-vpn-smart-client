package engine

import "golang.zx2c4.com/wireguard/tun"

// drainClose closes a test's netstack "system tunnel" while reading from
// it. Once the engine has disconnected nobody reads the tunnel, so a
// packet gVisor still sends (a FIN or a retransmission) blocks in
// WriteNotify holding the TCP endpoint's lock, and Close, which aborts
// that endpoint, waits for the lock forever. That hung the OpenVPN CI job
// until its 10 minute timeout.
func drainClose(dev tun.Device) {
	go func() {
		bufs := [][]byte{make([]byte, 65536)}
		sizes := []int{0}
		for {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				return
			}
		}
	}()
	dev.Close()
}
