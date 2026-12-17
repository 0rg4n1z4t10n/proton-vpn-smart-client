package tunnel

import (
	"context"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// NetTunnel is a user-space WireGuard tunnel. Nothing on the host changes;
// connections dialed through it exit at the server. Use it to probe servers.
type NetTunnel struct {
	cfg Config
	dev *wgDevice
	net *netstack.Net
}

// NewNetTunnel brings up a user-space tunnel and waits for the handshake.
func NewNetTunnel(ctx context.Context, cfg Config, logf Logf) (*NetTunnel, error) {
	return newNetTunnel(ctx, cfg, nil, logf)
}

// NewProtectedNetTunnel is NewNetTunnel with every socket passed to protect
// first, for hosts where the system tunnel would otherwise capture them.
func NewProtectedNetTunnel(ctx context.Context, cfg Config, protect ProtectSocket, logf Logf) (*NetTunnel, error) {
	return newNetTunnel(ctx, cfg, protect, logf)
}

func newNetTunnel(ctx context.Context, cfg Config, protect ProtectSocket, logf Logf) (*NetTunnel, error) {
	addrs := []netip.Addr{ClientIPv4}
	dns := []netip.Addr{DNSv4}
	if cfg.IPv6 {
		addrs = append(addrs, ClientIPv6)
		dns = append(dns, DNSv6)
	}
	tdev, tnet, err := netstack.CreateNetTUN(addrs, dns, cfg.mtu())
	if err != nil {
		return nil, err
	}
	dev, err := newWGDevice(cfg, tdev, protect, logf)
	if err != nil {
		tdev.Close()
		return nil, err
	}
	t := &NetTunnel{cfg: cfg, dev: dev, net: tnet}
	// Sending any packet into the tunnel makes WireGuard start the handshake.
	kick := func() {
		c, err := tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(DNSv4, 53))
		if err == nil {
			_, _ = c.Write([]byte{0})
			c.Close()
		}
	}
	if err := dev.waitHandshake(ctx, kick); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

// Config returns the tunnel's configuration.
func (t *NetTunnel) Config() Config { return t.cfg }

// DialContext dials through the tunnel. Host names resolve with Proton's DNS
// inside the tunnel.
func (t *NetTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return t.net.DialContext(ctx, network, address)
}

// LookupHost resolves a name through the tunnel.
func (t *NetTunnel) LookupHost(ctx context.Context, host string) ([]string, error) {
	return t.net.LookupContextHost(ctx, host)
}

// Stats returns byte counters and the last handshake.
func (t *NetTunnel) Stats() (rx, tx uint64, last time.Time) { return t.dev.Stats() }

// Close tears the tunnel down.
func (t *NetTunnel) Close() error {
	t.dev.Close()
	return nil
}
