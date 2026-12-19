package engine

import (
	"net/netip"
	"testing"
)

type sinkRec struct {
	got  *string
	name string
}

func (s sinkRec) push([]byte) { *s.got = s.name }

func TestAddressRules(t *testing.T) {
	var got string
	r := newRouter(func([]byte) {}, false)
	r.setPath("", sinkRec{&got, "default"})
	r.setPath("lan", sinkRec{&got, "lan"})
	r.setPath("host", sinkRec{&got, "host"})
	r.setDomainSets([]DomainSet{
		{ID: "lan", Enabled: true, CIDRs: []string{"203.0.113.0/24"}, Selection: Selection{Mode: ModeDirect}},
		{ID: "host", Enabled: true, CIDRs: []string{"203.0.113.7"}, Selection: Selection{Mode: ModeFastest, Country: "US"}},
	})
	send := func(dst string) string {
		got = ""
		r.Outbound(udp4Packet(netip.MustParseAddrPort("10.2.0.2:5000"), netip.AddrPortFrom(netip.MustParseAddr(dst), 443), []byte("x")))
		return got
	}
	if g := send("203.0.113.9"); g != "lan" {
		t.Fatalf("203.0.113.9 went to %q, want lan", g)
	}
	if g := send("203.0.113.7"); g != "host" {
		t.Fatalf("203.0.113.7 went to %q, want host (longest prefix)", g)
	}
	if g := send("198.51.100.1"); g != "default" {
		t.Fatalf("198.51.100.1 went to %q, want default", g)
	}

	s := DefaultSettings()
	s.DomainSets = []DomainSet{
		{ID: "lan", Name: "LAN", Enabled: true, CIDRs: []string{"203.0.113.0/24"}, Selection: Selection{Mode: ModeDirect}},
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if p := s.Plan(); !p.FullTunnel || len(p.BypassRoutes) != 1 || p.BypassRoutes[0] != "203.0.113.0/24" {
		t.Fatalf("plan %+v", p)
	}
	s.Default = Selection{Mode: ModeDirect}
	s.DomainSets[0].Selection = Selection{Mode: ModeFastest, Country: "US"}
	if p := s.Plan(); p.FullTunnel || len(p.TunnelRoutes) != 1 {
		t.Fatalf("only-sets plan %+v", p)
	}
	s.DomainSets[0].CIDRs = []string{"not-an-address"}
	if err := s.Validate(); err == nil {
		t.Fatal("a bad address rule should be an error")
	}
}
