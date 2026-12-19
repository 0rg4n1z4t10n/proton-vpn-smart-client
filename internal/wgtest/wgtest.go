// Package wgtest holds helpers for end-to-end tests that run WireGuard
// servers in the test process (see tunnel.TestServer).
package wgtest

import (
	"net/netip"
	"os"
	"runtime"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// Transports lists the transports end-to-end tests should cover here.
// wireguard-go's batched UDP sends fail in some sandboxed Linux kernels, so
// UDP is tested on Linux only when SMARTVPN_UDP_TEST=1 (CI on macOS always
// runs it).
func Transports() []tunnel.Transport {
	if runtime.GOOS == "linux" && os.Getenv("SMARTVPN_UDP_TEST") == "" {
		return []tunnel.Transport{tunnel.TCP}
	}
	return []tunnel.Transport{tunnel.UDP, tunnel.TCP}
}

// ServeDNS answers A queries at 10.2.0.1:53 inside a test server's network
// from table (fully qualified names, like "probe.test."). Unknown names get
// NXDOMAIN.
func ServeDNS(n *netstack.Net, table map[string]string) error {
	pc, err := n.ListenUDPAddrPort(netip.AddrPortFrom(tunnel.DNSv4, 53))
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			k, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:k])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			resp := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true}, Questions: []dnsmessage.Question{q}}
			ip, ok := table[q.Name.String()]
			switch {
			case ok && q.Type == dnsmessage.TypeA:
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()},
				}}
			case !ok:
				resp.RCode = dnsmessage.RCodeNameError
			}
			if out, err := resp.Pack(); err == nil {
				pc.WriteTo(out, addr)
			}
		}
	}()
	return nil
}
