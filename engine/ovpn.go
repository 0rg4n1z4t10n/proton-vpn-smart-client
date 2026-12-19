package engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/openvpn"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ovpnLink carries one path's packets over an OpenVPN session. The router
// and the system only ever see Proton's WireGuard addressing (10.2.0.2,
// DNS at 10.2.0.1), so packets are rewritten to and from the addresses
// the OpenVPN server pushed.
type ovpnLink struct {
	c   *openvpn.Conn
	nat addrNAT
}

// addrNAT maps the fixed tunnel addresses to the pushed ones.
type addrNAT struct {
	local4, dns4 netip.Addr // pushed
	local6, dns6 netip.Addr
}

func newAddrNAT(p openvpn.Pushed) addrNAT {
	n := addrNAT{local4: p.IPv4.Addr()}
	if p.IPv6.IsValid() {
		n.local6 = p.IPv6.Addr()
	}
	for _, d := range p.DNS {
		if d.Is4() && !n.dns4.IsValid() {
			n.dns4 = d
		}
		if d.Is6() && !n.dns6.IsValid() {
			n.dns6 = d
		}
	}
	if !n.dns4.IsValid() {
		n.dns4 = p.Gateway
	}
	return n
}

// out rewrites a packet the router sends; false drops it.
func (n addrNAT) out(pkt []byte) bool {
	ip, ok := parseIP(pkt)
	if !ok {
		return false
	}
	switch ip.version {
	case 4:
		if ip.src != tunnel.ClientIPv4 || !n.local4.IsValid() {
			return false
		}
		rewriteAddr(pkt, ip, true, n.local4)
		if ip.dst == tunnel.DNSv4 {
			if !n.dns4.IsValid() {
				return false
			}
			rewriteAddr(pkt, ip, false, n.dns4)
		}
	case 6:
		if ip.src != tunnel.ClientIPv6 || !n.local6.IsValid() {
			return false
		}
		rewriteAddr(pkt, ip, true, n.local6)
		if ip.dst == tunnel.DNSv6 {
			if !n.dns6.IsValid() {
				return false
			}
			rewriteAddr(pkt, ip, false, n.dns6)
		}
	}
	return true
}

// in rewrites a packet from the server; false drops it.
func (n addrNAT) in(pkt []byte) bool {
	ip, ok := parseIP(pkt)
	if !ok {
		return false
	}
	switch ip.version {
	case 4:
		if ip.dst != n.local4 {
			return false
		}
		rewriteAddr(pkt, ip, false, tunnel.ClientIPv4)
		if ip.src == n.dns4 {
			rewriteAddr(pkt, ip, true, tunnel.DNSv4)
		}
	case 6:
		if !n.local6.IsValid() || ip.dst != n.local6 {
			return false
		}
		rewriteAddr(pkt, ip, false, tunnel.ClientIPv6)
		if n.dns6.IsValid() && ip.src == n.dns6 {
			rewriteAddr(pkt, ip, true, tunnel.DNSv6)
		}
	}
	return true
}

// rewriteAddr replaces the source (src true) or destination address and
// patches the IP and transport checksums incrementally (RFC 1624).
func rewriteAddr(pkt []byte, ip ipInfo, src bool, to netip.Addr) {
	var off int
	var old []byte
	if ip.version == 4 {
		off = 16
		if src {
			off = 12
		}
		old = append([]byte(nil), pkt[off:off+4]...)
		a := to.As4()
		copy(pkt[off:], a[:])
		binary.BigEndian.PutUint16(pkt[10:], adjustSum(binary.BigEndian.Uint16(pkt[10:]), old, a[:]))
	} else {
		off = 24
		if src {
			off = 8
		}
		old = append([]byte(nil), pkt[off:off+16]...)
		a := to.As16()
		copy(pkt[off:], a[:])
	}
	newAddr := pkt[off : off+len(old)]
	// Only the first fragment carries the transport header.
	if ip.version == 4 && binary.BigEndian.Uint16(pkt[6:])&0x1fff != 0 {
		return
	}
	l4 := ip.payload
	var sumOff int
	switch ip.proto {
	case 6: // TCP
		sumOff = 16
	case 17: // UDP
		sumOff = 6
	case 58: // ICMPv6 has a pseudo-header; ICMPv4 doesn't
		sumOff = 2
	default:
		return
	}
	if len(l4) < sumOff+2 {
		return
	}
	cur := binary.BigEndian.Uint16(l4[sumOff:])
	if ip.proto == 17 && ip.version == 4 && cur == 0 {
		return // no checksum
	}
	next := adjustSum(cur, old, newAddr)
	if ip.proto == 17 && next == 0 {
		next = 0xffff
	}
	binary.BigEndian.PutUint16(l4[sumOff:], next)
}

// adjustSum updates a ones' complement checksum for a change of old to
// new (equal lengths, even).
func adjustSum(sum uint16, old, new []byte) uint16 {
	s := uint32(^sum)
	for i := 0; i+1 < len(old); i += 2 {
		s += uint32(^binary.BigEndian.Uint16(old[i:])) & 0xffff
		s += uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func (l *ovpnLink) push(pkt []byte) {
	p := append([]byte(nil), pkt...)
	if l.nat.out(p) {
		_ = l.c.WritePacket(p)
	}
}

func (l *ovpnLink) pump(deliver func([]byte)) {
	for {
		p, err := l.c.ReadPacket()
		if err != nil {
			return
		}
		if l.nat.in(p) {
			deliver(p)
		}
	}
}

// ovpnConfig builds the OpenVPN client config for an endpoint with the
// given key and certificate.
func (e *Engine) ovpnConfig(k *proton.KeyPair, cert *proton.Certificate, ep Endpoint) (openvpn.Config, error) {
	if k == nil || cert == nil {
		return openvpn.Config{}, ErrSignedOut
	}
	blk, _ := pem.Decode([]byte(cert.Certificate))
	if blk == nil {
		return openvpn.Config{}, errors.New("certificate from Proton is not PEM")
	}
	e.mu.Lock()
	s, ports := e.st.Settings, e.st.OpenVPNPorts
	e.mu.Unlock()
	if len(ports.UDP) == 0 && len(ports.TCP) == 0 {
		ports = proton.DefaultOpenVPNPorts
	}
	tr := s.transport()
	plat := "mac"
	if runtime.GOOS == "ios" {
		plat = "ios"
	}
	protect := e.opts.Protect
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Control: tunnel.ControlFor(protect)}
		return d.DialContext(ctx, network, address)
	}
	return openvpn.Config{
		Remote:      netip.AddrPortFrom(ep.Entry, uint16(portFor(ep, tr, s.Port, ports))),
		TCP:         tr == tunnel.TCP,
		Certificate: tls.Certificate{Certificate: [][]byte{blk.Bytes}, PrivateKey: k.Ed25519},
		ServerName:  ep.Domain,
		CA:          e.opts.OpenVPNCA,
		TLSCrypt:    e.opts.OpenVPNTLSCrypt,
		Dial:        dial,
		Platform:    plat,
		Logf:        e.opts.Logf,
	}, nil
}

func ovpnKey(cfg openvpn.Config) string {
	return fmt.Sprintf("openvpn|%s|%v", cfg.Remote, cfg.TCP)
}

// ovpnNet is a user-space network over an OpenVPN session, for probes.
type ovpnNet struct {
	c   *openvpn.Conn
	dev tun.Device
	net *netstack.Net
}

func dialOVPNNet(ctx context.Context, cfg openvpn.Config) (*ovpnNet, error) {
	c, err := openvpn.Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	p := c.Pushed()
	addrs := []netip.Addr{p.IPv4.Addr()}
	dns := p.DNS
	if len(dns) == 0 && p.Gateway.IsValid() {
		dns = []netip.Addr{p.Gateway}
	}
	mtu := min(p.MTU, 1400)
	dev, tnet, err := netstack.CreateNetTUN(addrs, dns, mtu)
	if err != nil {
		c.Close()
		return nil, err
	}
	n := &ovpnNet{c: c, dev: dev, net: tnet}
	go func() {
		for {
			pkt, err := c.ReadPacket()
			if err != nil {
				return
			}
			if _, err := dev.Write([][]byte{pkt}, 0); err != nil {
				return
			}
		}
	}()
	go func() {
		bufs := [][]byte{make([]byte, 65536)}
		sizes := []int{0}
		for {
			k, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			if k > 0 {
				_ = c.WritePacket(append([]byte(nil), bufs[0][:sizes[0]]...))
			}
		}
	}()
	return n, nil
}

func (n *ovpnNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return n.net.DialContext(ctx, network, address)
}

func (n *ovpnNet) Close() {
	n.c.Close()
	n.dev.Close()
}

// probeOVPNConfig is the OpenVPN config for probes, with the probe key.
func (e *Engine) probeOVPNConfig(ep Endpoint) (openvpn.Config, error) {
	k, _ := e.probeKeyPair()
	e.mu.Lock()
	cert := e.st.ProbeCert
	if e.opts.ProbeWithMainKey {
		cert = e.st.Cert
	}
	e.mu.Unlock()
	return e.ovpnConfig(k, cert, ep)
}
