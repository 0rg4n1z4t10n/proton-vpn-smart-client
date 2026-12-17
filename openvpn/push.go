package openvpn

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// splitOptions splits a PUSH_REPLY body (",opt a,opt b") into options.
func splitOptions(s string) []string {
	var out []string
	for _, o := range strings.Split(s, ",") {
		if o = strings.TrimSpace(o); o != "" {
			out = append(out, o)
		}
	}
	return out
}

// pushDone reports whether a (possibly split) push has ended: only a
// "push-continuation 2" asks for more.
func pushDone(opts []string) bool {
	for i := len(opts) - 1; i >= 0; i-- {
		if strings.HasPrefix(opts[i], "push-continuation ") {
			return strings.TrimPrefix(opts[i], "push-continuation ") != "2"
		}
	}
	return true
}

func parsePush(opts []string) (Pushed, error) {
	p := Pushed{PeerID: -1, Cipher: "AES-256-GCM", MTU: 1500, Ping: 10 * time.Second, Restart: 60 * time.Second, Raw: strings.Join(opts, ",")}
	for _, o := range opts {
		f := strings.Fields(o)
		if len(f) == 0 {
			continue
		}
		arg := func(i int) string {
			if i < len(f) {
				return f[i]
			}
			return ""
		}
		switch f[0] {
		case "ifconfig":
			ip, err := netip.ParseAddr(arg(1))
			if err != nil || !ip.Is4() {
				return p, fmt.Errorf("bad pushed address %q", o)
			}
			bits := 32
			if m, err := netip.ParseAddr(arg(2)); err == nil && m.Is4() {
				b := m.As4()
				if ones, size := net.IPv4Mask(b[0], b[1], b[2], b[3]).Size(); size == 32 && ones > 0 {
					bits = ones
				}
			}
			p.IPv4 = netip.PrefixFrom(ip, bits)
		case "ifconfig-ipv6":
			if pfx, err := netip.ParsePrefix(arg(1)); err == nil {
				p.IPv6 = pfx
			}
		case "route-gateway":
			if a, err := netip.ParseAddr(arg(1)); err == nil {
				p.Gateway = a
			}
		case "dhcp-option":
			if strings.EqualFold(arg(1), "DNS") || strings.EqualFold(arg(1), "DNS6") {
				if a, err := netip.ParseAddr(arg(2)); err == nil {
					p.DNS = append(p.DNS, a)
				}
			}
		case "dns":
			// dns server N address A [B...]
			if arg(1) == "server" && arg(3) == "address" {
				for _, s := range f[4:] {
					if ap, err := netip.ParseAddrPort(s); err == nil {
						p.DNS = append(p.DNS, ap.Addr())
					} else if a, err := netip.ParseAddr(s); err == nil {
						p.DNS = append(p.DNS, a)
					}
				}
			}
		case "tun-mtu":
			if n, err := strconv.Atoi(arg(1)); err == nil && n >= 576 {
				p.MTU = n
			}
		case "peer-id":
			if n, err := strconv.Atoi(arg(1)); err == nil && n >= 0 && n < 1<<24 {
				p.PeerID = n
			}
		case "cipher":
			p.Cipher = arg(1)
		case "key-derivation":
			p.EKM = arg(1) == "tls-ekm"
		case "protocol-flags":
			for _, fl := range f[1:] {
				if fl == "tls-ekm" {
					p.EKM = true
				}
			}
		case "ping":
			if n, err := strconv.Atoi(arg(1)); err == nil && n > 0 {
				p.Ping = time.Duration(n) * time.Second
			}
		case "ping-restart":
			if n, err := strconv.Atoi(arg(1)); err == nil && n > 0 {
				p.Restart = time.Duration(n) * time.Second
			}
		case "comp-lzo", "compress":
			// Proton doesn't compress; a server that frames packets with a
			// compression byte would need one on every packet.
			if !(f[0] == "comp-lzo" && arg(1) == "no") && arg(1) != "" {
				return p, fmt.Errorf("server wants compression (%q), which isn't supported", o)
			}
		}
	}
	if !p.IPv4.IsValid() {
		return p, fmt.Errorf("server pushed no address: %s", p.Raw)
	}
	return p, nil
}
