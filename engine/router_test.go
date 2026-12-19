package engine

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

type fakeSink struct {
	mu   sync.Mutex
	pkts [][]byte
}

func (f *fakeSink) push(p []byte) { f.mu.Lock(); f.pkts = append(f.pkts, p); f.mu.Unlock() }
func (f *fakeSink) n() int        { f.mu.Lock(); defer f.mu.Unlock(); return len(f.pkts) }

func dnsMsg(t *testing.T, id uint16, name string, response bool, addrs ...netip.Addr) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: response, RecursionDesired: true})
	b.EnableCompression()
	n := dnsmessage.MustNewName(name)
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if response {
		if err := b.StartAnswers(); err != nil {
			t.Fatal(err)
		}
		for _, a := range addrs {
			if err := b.AResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.AResource{A: a.As4()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRouterDomainSets(t *testing.T) {
	var written [][]byte
	r := newRouter(func(p []byte) { written = append(written, p) }, false)
	r.setDomainSets([]DomainSet{
		{ID: "video", Domains: []string{"example-video.com"}, Enabled: true},
		{ID: "work", Domains: []string{"corp.example.org"}, Enabled: true},
	})
	def, video, work := &fakeSink{}, &fakeSink{}, &fakeSink{}
	r.setPath("", def)
	r.setPath("video", video)
	r.setPath("work", work)

	client := netip.AddrPortFrom(tunnel.ClientIPv4, 50000)
	dns := netip.AddrPortFrom(tunnel.DNSv4, 53)

	// A query for a video name goes out through the video session.
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 7, "cdn.example-video.com.", false)))
	if video.n() != 1 || def.n() != 0 {
		t.Fatalf("query routed wrong: video=%d default=%d", video.n(), def.n())
	}
	// Its answer pins the address to the video set.
	vip := netip.MustParseAddr("203.0.113.10")
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 7, "cdn.example-video.com.", true, vip)))
	if len(written) != 1 {
		t.Fatalf("answer not delivered to the system")
	}
	r.Outbound(udp4Packet(client, netip.AddrPortFrom(vip, 443), []byte("hi")))
	if video.n() != 2 {
		t.Fatalf("pinned traffic not on video session")
	}
	// Unknown destinations use the default session.
	r.Outbound(udp4Packet(client, netip.MustParseAddrPort("198.51.100.1:443"), []byte("hi")))
	if def.n() != 1 {
		t.Fatalf("default traffic not on default session")
	}
	// Names outside every set resolve through the default session, and a
	// later default answer for the same address unpins it.
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 8, "other.example.net.", false)))
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 8, "other.example.net.", true, vip)))
	if def.n() != 2 {
		t.Fatalf("default query went elsewhere")
	}
	r.Outbound(udp4Packet(client, netip.AddrPortFrom(vip, 443), []byte("hi")))
	if def.n() != 3 {
		t.Fatalf("address should follow the latest answer")
	}
	// A set without a session falls back to the default.
	r.setPath("work", nil)
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 9, "corp.example.org.", false)))
	if def.n() != 4 || work.n() != 0 {
		t.Fatalf("set without a path should use the default")
	}
	// IPv6 is dropped unless allowed.
	v6 := make([]byte, 60)
	v6[0] = 0x60
	v6[5] = 20
	r.Outbound(v6)
	if def.n() != 4 {
		t.Fatalf("IPv6 should be dropped")
	}
}

func TestRouterExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	r := newRouter(func([]byte) {}, false)
	r.now = func() time.Time { return now }
	r.setDomainSets([]DomainSet{{ID: "a", Domains: []string{"a.test"}, Enabled: true}})
	r.setPath("", &fakeSink{})
	client := netip.AddrPortFrom(tunnel.ClientIPv4, 1234)
	dns := netip.AddrPortFrom(tunnel.DNSv4, 53)
	ip := netip.MustParseAddr("192.0.2.5")
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 1, "x.a.test.", false)))
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 1, "x.a.test.", true, ip)))
	if r.pinnedCount()["a"] != 1 {
		t.Fatal("not pinned")
	}
	now = now.Add(5 * time.Minute)
	r.Outbound(udp4Packet(client, netip.AddrPortFrom(ip, 80), nil))
	now = now.Add(5 * time.Minute)
	r.expire()
	if r.pinnedCount()["a"] != 1 {
		t.Fatal("pin used 5 minutes ago should stay")
	}
	now = now.Add(pinIdle)
	r.expire()
	if r.pinnedCount()["a"] != 0 {
		t.Fatal("idle pin should expire")
	}
	// Removing the set drops its pins.
	r.Outbound(udp4Packet(client, dns, dnsMsg(t, 2, "x.a.test.", false)))
	r.Inbound(udp4Packet(dns, client, dnsMsg(t, 2, "x.a.test.", true, ip)))
	r.setDomainSets(nil)
	if r.pinnedCount()["a"] != 0 {
		t.Fatal("pins of removed set should go")
	}
}
