package engine

import (
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// vtun is the TUN device one WireGuard session sees. The router pushes the
// packets this session should encrypt into it, and whatever WireGuard
// decrypts is handed back to the router.
type vtun struct {
	mtu     int
	in      chan []byte
	deliver func(pkt []byte)
	events  chan tun.Event
	closed  chan struct{}
	once    sync.Once
}

func newVTun(mtu int, deliver func([]byte)) *vtun {
	v := &vtun{mtu: mtu, in: make(chan []byte, 1024), deliver: deliver, events: make(chan tun.Event, 1), closed: make(chan struct{})}
	v.events <- tun.EventUp
	return v
}

// push queues a packet for encryption. It drops when the queue is full,
// like a congested link.
func (v *vtun) push(pkt []byte) {
	select {
	case v.in <- pkt:
	case <-v.closed:
	default:
	}
}

func (v *vtun) File() *os.File           { return nil }
func (v *vtun) MTU() (int, error)        { return v.mtu, nil }
func (v *vtun) Name() (string, error)    { return "vtun", nil }
func (v *vtun) Events() <-chan tun.Event { return v.events }
func (v *vtun) BatchSize() int           { return 32 }

func (v *vtun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var first []byte
	select {
	case first = <-v.in:
	case <-v.closed:
		return 0, os.ErrClosed
	}
	n := 0
	put := func(p []byte) {
		sizes[n] = copy(bufs[n][offset:], p)
		n++
	}
	put(first)
	for n < len(bufs) {
		select {
		case p := <-v.in:
			put(p)
		default:
			return n, nil
		}
	}
	return n, nil
}

func (v *vtun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if len(b) > offset {
			v.deliver(b[offset:])
		}
	}
	return len(bufs), nil
}

func (v *vtun) Close() error {
	v.once.Do(func() {
		close(v.closed)
		close(v.events)
	})
	return nil
}
