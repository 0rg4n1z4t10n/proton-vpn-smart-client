package tunnel

import (
	"context"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Device is a WireGuard tunnel on a TUN the caller supplies, such as the
// system tunnel or a per-session virtual one.
type Device struct {
	cfg Config
	w   *wgDevice
}

// NewDevice starts WireGuard on tdev and waits for the handshake. kick, if
// set, is called about once a second until the handshake completes; it
// should push any packet into tdev so WireGuard starts one.
func NewDevice(ctx context.Context, cfg Config, tdev tun.Device, protect ProtectSocket, logf Logf, kick func()) (*Device, error) {
	w, err := newWGDevice(cfg, tdev, protect, logf)
	if err != nil {
		return nil, err
	}
	if err := w.waitHandshake(ctx, kick); err != nil {
		w.Close()
		return nil, err
	}
	return &Device{cfg: cfg, w: w}, nil
}

// MTU is the packet size the tunnel carries.
func (d *Device) MTU() int { return d.cfg.mtu() }

// Config returns the device's configuration.
func (d *Device) Config() Config { return d.cfg }

// Stats returns byte counters and the last handshake.
func (d *Device) Stats() (rx, tx uint64, last time.Time) { return d.w.Stats() }

// Close stops WireGuard and closes the TUN.
func (d *Device) Close() { d.w.Close() }

// MTUFor returns the MTU a config will use.
func MTUFor(cfg Config) int { return cfg.mtu() }
