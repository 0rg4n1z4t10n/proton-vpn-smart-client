package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// directSink stands for "no VPN". Host routes keep a direct set's traffic
// out of the tunnel, so what reaches it is DNS: queries for names in a
// direct set (or, when only domain sets use the VPN, for any other name).
// It answers them with the network's own resolvers, outside the tunnel,
// and hands the answer back to the router so the addresses get their
// routes before the system sees them. Anything else is dropped.
type directSink struct {
	ctx       context.Context
	resolvers []netip.AddrPort
	dialer    *net.Dialer
	deliver   func([]byte)
	logf      func(string, ...any)

	sem      chan struct{}
	dropOnce sync.Once
}

func newDirectSink(ctx context.Context, resolvers []netip.AddrPort, protect tunnel.ProtectSocket, deliver func([]byte), logf func(string, ...any)) *directSink {
	d := &directSink{
		ctx:       ctx,
		resolvers: resolvers,
		dialer:    &net.Dialer{Timeout: 3 * time.Second},
		deliver:   deliver,
		logf:      logf,
		sem:       make(chan struct{}, 64),
	}
	if protect != nil {
		d.dialer.Control = tunnel.ControlFor(protect)
	}
	return d
}

func (d *directSink) push(pkt []byte) {
	ip, ok := parseIP(pkt)
	if ok && ip.proto == protoUDP && isTunnelDNS(ip.dst) {
		if sp, dp, q, ok := udpPorts(ip.payload); ok && dp == 53 {
			select {
			case d.sem <- struct{}{}:
			default:
				return // too many in flight; the client retries
			}
			client := netip.AddrPortFrom(ip.src, sp)
			server := netip.AddrPortFrom(ip.dst, dp)
			q = append([]byte(nil), q...)
			go func() {
				defer func() { <-d.sem }()
				if a := d.resolve(q); a != nil {
					d.deliver(udpPacket(server, client, a))
				}
			}()
			return
		}
	}
	d.dropOnce.Do(func() {
		d.logf("dropping a packet for a direct route that reached the tunnel (the host route may not be in place yet)")
	})
}

// resolve asks each resolver in turn, over UDP, and over TCP when the
// answer was truncated.
func (d *directSink) resolve(q []byte) []byte {
	for _, rs := range d.resolvers {
		ctx, cancel := context.WithTimeout(d.ctx, 4*time.Second)
		a, err := d.exchange(ctx, "udp", rs, q)
		if err == nil && len(a) > 2 && a[2]&0x02 != 0 { // TC
			if b, err2 := d.exchange(ctx, "tcp", rs, q); err2 == nil {
				a = b
			}
		}
		cancel()
		if err == nil {
			return a
		}
		if d.ctx.Err() != nil {
			return nil
		}
	}
	return nil
}

func (d *directSink) exchange(ctx context.Context, network string, rs netip.AddrPort, q []byte) ([]byte, error) {
	c, err := d.dialer.DialContext(ctx, network, rs.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if network == "tcp" {
		msg := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(msg, uint16(len(q)))
		copy(msg[2:], q)
		if _, err := c.Write(msg); err != nil {
			return nil, err
		}
		r := bufio.NewReader(c)
		var n uint16
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return nil, err
		}
		b := make([]byte, n)
		_, err := readFull(r, b)
		return b, err
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, 65535)
	for {
		n, err := c.Read(b)
		if err != nil {
			return nil, err
		}
		if n >= 2 && len(q) >= 2 && b[0] == q[0] && b[1] == q[1] {
			return b[:n], nil
		}
	}
}

func readFull(r *bufio.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := r.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// fallbackResolvers are used when the network's own can't be found.
var fallbackResolvers = []netip.AddrPort{
	netip.MustParseAddrPort("1.1.1.1:53"),
	netip.MustParseAddrPort("9.9.9.9:53"),
}

// systemResolvers reads the network's resolvers from /etc/resolv.conf,
// leaving out the tunnel's own. Hosts read them before the tunnel takes
// over DNS.
func systemResolvers() []netip.AddrPort {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.AddrPort
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 2 || fs[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(strings.Split(fs[1], "%")[0])
		if err != nil || isTunnelDNS(a) {
			continue
		}
		out = append(out, netip.AddrPortFrom(a, 53))
	}
	return out
}

// udpPacket builds a UDP packet for either IP version.
func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	if src.Addr().Is4() {
		return udp4Packet(src, dst, payload)
	}
	return udp6Packet(src, dst, payload)
}

// udp6Packet builds an IPv6/UDP packet; IPv6 needs the UDP checksum.
func udp6Packet(src, dst netip.AddrPort, payload []byte) []byte {
	ul := 8 + len(payload)
	p := make([]byte, 40+ul)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(ul))
	p[6] = protoUDP
	p[7] = 64
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	u := p[40:]
	binary.BigEndian.PutUint16(u[0:2], src.Port())
	binary.BigEndian.PutUint16(u[2:4], dst.Port())
	binary.BigEndian.PutUint16(u[4:6], uint16(ul))
	copy(u[8:], payload)
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(p[8:40])
	sum += uint32(ul) + protoUDP
	add(u)
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	c := ^uint16(sum)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:8], c)
	return p
}
