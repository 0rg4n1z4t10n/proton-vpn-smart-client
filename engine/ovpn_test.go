package engine

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/fakeproton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/ovpntest"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/openvpn"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

func TestAddrNATChecksums(t *testing.T) {
	n := newAddrNAT(openvpn.Pushed{IPv4: netip.MustParsePrefix("10.96.3.7/16"), DNS: []netip.Addr{netip.MustParseAddr("10.96.0.1")}})
	pkt := udp4Packet(netip.AddrPortFrom(tunnel.ClientIPv4, 5353), netip.AddrPortFrom(tunnel.DNSv4, 53), []byte("query"))
	if !n.out(pkt) {
		t.Fatal("dropped")
	}
	want := udp4Packet(netip.MustParseAddrPort("10.96.3.7:5353"), netip.MustParseAddrPort("10.96.0.1:53"), []byte("query"))
	if string(pkt) != string(want) {
		t.Fatalf("rewritten packet\n got %x\nwant %x", pkt, want)
	}
	back := udp4Packet(netip.MustParseAddrPort("10.96.0.1:53"), netip.MustParseAddrPort("10.96.3.7:5353"), []byte("answer"))
	if !n.in(back) {
		t.Fatal("dropped reply")
	}
	want = udp4Packet(netip.AddrPortFrom(tunnel.DNSv4, 53), netip.AddrPortFrom(tunnel.ClientIPv4, 5353), []byte("answer"))
	if string(back) != string(want) {
		t.Fatalf("reply\n got %x\nwant %x", back, want)
	}
	other := udp4Packet(netip.MustParseAddrPort("1.2.3.4:1"), netip.MustParseAddrPort("10.96.9.9:2"), nil)
	if n.in(other) {
		t.Fatal("accepted a packet for another address")
	}
}

// TestEngineOverOpenVPN connects the engine to a real OpenVPN server,
// picking it with a probe, and fetches a page through the tunnel.
func TestEngineOverOpenVPN(t *testing.T) {
	if why := ovpntest.Available(); why != "" {
		t.Skip(why)
	}
	for i, tcp := range []bool{false, true} {
		name := map[bool]string{false: "udp", true: "tcp"}[tcp]
		t.Run(name, func(t *testing.T) {
			srv := ovpntest.Start(t, ovpntest.Options{TCP: tcp, Port: 22194 + i, Subnet: 110 + i})
			// A web server on the far end of the tunnel.
			ln, err := net.Listen("tcp", netip.AddrPortFrom(srv.Gateway, 80).String())
			if err != nil {
				t.Fatal(err)
			}
			hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "OVPN "+r.RemoteAddr) })}
			go hs.Serve(ln)
			defer hs.Close()

			opts := &fakeproton.APIOptions{IssueCert: srv.IssueCert, OpenVPN: []fakeproton.OpenVPNServer{
				{Name: "SE#1", Country: "SE", Domain: "wrong.example", Addr: srv.Addr, TCP: tcp}, // fails the name check
				{Name: "SE#2", Country: "SE", Domain: srv.Domain, Addr: srv.Addr, TCP: tcp},
			}}
			hsAPI := fakeproton.NewAPIWith(nil, opts)
			defer hsAPI.Close()
			api := proton.NewClient()
			api.BaseURL = hsAPI.URL
			api.SetSession(&proton.Session{UID: "uid", AccessToken: "token", Username: "tester"})
			tc := openvpn.StaticKey(srv.TLSCrypt)
			e, err := New(Options{API: api, Logf: tunnel.TestLogf(t), OpenVPNCA: srv.CA, OpenVPNTLSCrypt: &tc})
			if err != nil {
				t.Fatal(err)
			}
			s := DefaultSettings()
			s.Protocol = ProtoOpenVPN
			s.Transport = map[bool]tunnel.Transport{false: tunnel.UDP, true: tunnel.TCP}[tcp]
			s.Default = Selection{Mode: ModeProbe, Country: "SE", Probe: &ProbeSpec{URL: "http://" + srv.Gateway.String() + "/", SamplePercent: 100, TimeoutSeconds: 10}}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := e.SetSettings(ctx, s); err != nil {
				t.Fatal(err)
			}
			sys, snet, err := netstack.CreateNetTUN([]netip.Addr{tunnel.ClientIPv4}, []netip.Addr{tunnel.DNSv4}, 1380)
			if err != nil {
				t.Fatal(err)
			}
			defer drainClose(sys)
			if err := e.Connect(ctx, sys, 0); err != nil {
				t.Fatal(err)
			}
			defer e.Disconnect()
			hc := &http.Client{Transport: &http.Transport{DialContext: snet.DialContext, DisableKeepAlives: true}, Timeout: 10 * time.Second}
			// 10.2.0.1 is rewritten to the pushed DNS address, which is
			// the server's tunnel address here.
			resp, err := hc.Get("http://10.2.0.1/")
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if got := string(b); len(got) < 5 || got[:5] != "OVPN " {
				t.Fatalf("got %q", got)
			}
			st := e.Status()
			if len(st.Paths) != 1 || st.Paths[0].Server != "SE#2" || st.Protocol != ProtoOpenVPN {
				t.Fatalf("status %+v", st)
			}
			if p := st.Paths[0].Probe; len(p) != 2 || !p[0].OK || p[1].OK {
				t.Fatalf("probe results %+v", p)
			}
			if st.Paths[0].RxBytes == 0 {
				t.Fatal("no bytes counted")
			}
		})
	}
}
