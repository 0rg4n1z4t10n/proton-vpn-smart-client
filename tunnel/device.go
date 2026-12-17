package tunnel

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// Logf receives log lines. nil discards them.
type Logf func(format string, args ...any)

// ErrHandshakeTimeout means the server never answered the WireGuard handshake.
var ErrHandshakeTimeout = errors.New("wireguard handshake timed out")

// ProtectSocket is called with every socket the bind opens, before connect.
// On macOS the system tunnel uses it to pin sockets to the physical interface.
type ProtectSocket func(fd int) int

func noProtect(int) int { return 0 }

type wgDevice struct {
	dev       *device.Device
	closeOnce sync.Once
}

func newBind(t Transport, protect ProtectSocket, logf Logf) conn.Bind {
	switch t {
	case TCP:
		return newStreamBind(false, protect, logf)
	case TLS:
		return newStreamBind(true, protect, logf)
	default:
		return newUDPBind(protect)
	}
}

func newWGDevice(cfg Config, tdev tun.Device, protect ProtectSocket, logf Logf) (*wgDevice, error) {
	if !cfg.Transport.Valid() {
		return nil, fmt.Errorf("unknown transport %q", cfg.Transport)
	}
	discard := func(string, ...any) {}
	vlog, elog := discard, discard
	var blog Logf
	if logf != nil {
		prefix := cfg.ServerName
		vlog = func(f string, a ...any) { logf("[%s] "+f, append([]any{prefix}, a...)...) }
		elog = func(f string, a ...any) { logf("[%s] error: "+f, append([]any{prefix}, a...)...) }
		blog = vlog
	}
	dev := device.NewDevice(tdev, newBind(cfg.Transport, protect, blog), &device.Logger{Verbosef: vlog, Errorf: elog})
	w := &wgDevice{dev: dev}
	conf, err := cfg.uapi()
	if err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.IpcSet(conf); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure wireguard: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring up wireguard: %w", err)
	}
	return w, nil
}

// waitHandshake triggers traffic via kick and waits for a completed handshake.
func (w *wgDevice) waitHandshake(ctx context.Context, kick func()) error {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	lastKick := time.Time{}
	for {
		if w.lastHandshake() {
			return nil
		}
		if kick != nil && time.Since(lastKick) > time.Second {
			kick()
			lastKick = time.Now()
		}
		select {
		case <-ctx.Done():
			return ErrHandshakeTimeout
		case <-t.C:
		}
	}
}

func (w *wgDevice) lastHandshake() bool {
	s, err := w.dev.IpcGet()
	if err != nil {
		return false
	}
	return handshakeDone(s)
}

func (w *wgDevice) Close() {
	w.closeOnce.Do(func() {
		w.dev.Close()
	})
}

// Stats returns transfer counters and the last handshake time.
func (w *wgDevice) Stats() (rx, tx uint64, last time.Time) {
	s, err := w.dev.IpcGet()
	if err != nil {
		return
	}
	return parseStats(s)
}

// ControlFor turns a ProtectSocket into a net.Dialer Control function.
// A nil protect leaves sockets as they are.
func ControlFor(protect ProtectSocket) func(network, address string, rc syscall.RawConn) error {
	if protect == nil {
		return nil
	}
	return func(_, _ string, rc syscall.RawConn) error {
		var st int
		if err := rc.Control(func(fd uintptr) { st = protect(int(fd)) }); err != nil {
			return err
		}
		if st < 0 {
			return errors.New("could not protect socket")
		}
		return nil
	}
}
