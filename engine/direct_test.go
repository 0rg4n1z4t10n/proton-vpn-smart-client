package engine

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

type routeLog struct {
	mu          sync.Mutex
	add, remove []netip.Addr
	written     int // packets the system had seen when the hook ran
}

func TestRouterBypassSetGetsHostRoutes(t *testing.T) {
	var mu sync.Mutex
	var written [][]byte
	r := newRouter(func(p []byte) { mu.Lock(); written = append(written, p); mu.Unlock() }, false)
	var log routeLog
	r.routeHook = func(add, remove []netip.Addr) error {
		mu.Lock()
		n := len(written)
		mu.Unlock()
		log.mu.Lock()
		log.add = append(log.add, add...)
		log.remove = append(log.remove, remove...)
		log.written = n
		log.mu.Unlock()
		return nil
	}
	r.setDomainSets([]DomainSet{{ID: "bank", Domains: []string{"bank.test"}, Enabled: true}})
	def, bank := &fakeSink{}, &fakeSink{}
	r.setPath("", def)
	r.setPath("bank", bank)
	r.setDirect("bank", true)

	client := netip.AddrPortFrom(tunnel.ClientIPv4, 50000)
	dns := netip.AddrPortFrom(tunnel.DNSv4, 53)
	ip := netip.MustParseAddr("192.0.2.80")
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 3, "www.bank.test.", false)))
	if bank.n() != 1 {
		t.Fatal("bypass query should go to the direct path")
	}
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 3, "www.bank.test.", true, ip)))
	if len(log.add) != 1 || log.add[0] != ip || log.written != 0 {
		t.Fatalf("route must be added before the answer is delivered: add=%v written=%d", log.add, log.written)
	}
	// Asking again adds nothing.
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 4, "www.bank.test.", false)))
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 4, "www.bank.test.", true, ip)))
	if len(log.add) != 1 {
		t.Fatalf("route added twice: %v", log.add)
	}
	// A VPN name resolving to the same address takes it back.
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 5, "other.test.", false)))
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 5, "other.test.", true, ip)))
	if len(log.remove) != 1 || log.remove[0] != ip {
		t.Fatalf("route not removed: %v", log.remove)
	}
	// Switching the set to the VPN removes its routes.
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 6, "www.bank.test.", false)))
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 6, "www.bank.test.", true, ip)))
	r.setDirect("bank", false)
	if len(log.remove) != 2 || len(r.routedAddrs()) != 0 {
		t.Fatalf("routes left after the set moved to the VPN: %v", r.routedAddrs())
	}
}

func TestRouterOnlySetsUseTheVPN(t *testing.T) {
	r := newRouter(func([]byte) {}, false)
	var added []netip.Addr
	r.routeHook = func(add, remove []netip.Addr) error { added = append(added, add...); return nil }
	r.setDomainSets([]DomainSet{{ID: "tv", Domains: []string{"tv.test"}, Enabled: true}})
	direct, tv := &fakeSink{}, &fakeSink{}
	r.setPath("", direct)
	r.setDirect("", true)
	r.setPath("tv", tv)
	client := netip.AddrPortFrom(tunnel.ClientIPv4, 50000)
	dns := netip.AddrPortFrom(tunnel.DNSv4, 53)
	ip := netip.MustParseAddr("192.0.2.90")
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 1, "a.tv.test.", false)))
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 1, "a.tv.test.", true, ip)))
	if tv.n() != 1 || len(added) != 1 || added[0] != ip {
		t.Fatalf("the set's address should get a route into the tunnel: %v", added)
	}
	// Other names resolve directly and need no routes.
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 2, "plain.test.", false)))
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 2, "plain.test.", true, netip.MustParseAddr("192.0.2.91"))))
	if direct.n() != 1 || len(added) != 1 {
		t.Fatalf("direct names: sink=%d routes=%v", direct.n(), added)
	}
}

// TestDirectSinkResolvesOutside answers a query from the tunnel with a
// resolver reached outside it.
func TestDirectSinkResolvesOutside(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ip := netip.MustParseAddr("192.0.2.7")
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(b[:n])
			if err != nil {
				continue
			}
			q, _ := p.Question()
			out := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
			out.StartQuestions()
			out.Question(q)
			out.StartAnswers()
			out.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip.As4()})
			msg, _ := out.Finish()
			pc.WriteTo(msg, from)
		}
	}()
	got := make(chan []byte, 1)
	rs := []netip.AddrPort{netip.MustParseAddrPort(pc.LocalAddr().String())}
	d := newDirectSink(context.Background(), rs, nil, func(p []byte) { got <- p }, t.Logf)
	client := netip.AddrPortFrom(tunnel.ClientIPv4, 40000)
	dns := netip.AddrPortFrom(tunnel.DNSv4, 53)
	d.push(udp4Packet(client, dns, dnsMsg(t, 42, "example.test.", false)))
	select {
	case p := <-got:
		info, ok := parseIP(p)
		if !ok || info.src != tunnel.DNSv4 || info.dst != tunnel.ClientIPv4 {
			t.Fatalf("bad answer packet %+v", info)
		}
		_, _, data, _ := udpPorts(info.payload)
		_, ans, ok := dnsAnswers(data)
		if !ok || len(ans) != 1 || ans[0].addr != ip {
			t.Fatalf("answers %+v", ans)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
}

func TestPlan(t *testing.T) {
	s := DefaultSettings()
	if p := s.Plan(); !p.FullTunnel {
		t.Fatal("default should be a full tunnel")
	}
	s.Default = Selection{Mode: ModeDirect}
	s.DomainSets = []DomainSet{
		{ID: "a", Domains: []string{"*.A.test", "b.test."}, Enabled: true, Selection: Selection{Mode: ModeFastest, Country: "US"}},
		{ID: "b", Domains: []string{"skip.test"}, Enabled: true, Selection: Selection{Mode: ModeDirect}},
		{ID: "c", Domains: []string{"off.test"}, Selection: Selection{Mode: ModeFastest, Country: "US"}},
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	p := s.Plan()
	if p.FullTunnel || len(p.TunnelDomains) != 2 || p.TunnelDomains[0] != "a.test" || p.TunnelDomains[1] != "b.test" {
		t.Fatalf("plan %+v", p)
	}
}
