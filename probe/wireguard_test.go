package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/wgtest"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// TestProbeThroughWireGuard runs the whole path: sample, open a user space
// WireGuard tunnel to an in-process server, send the HTTP probe inside it,
// resolve the name with the server's DNS, check and rank.
func TestProbeThroughWireGuard(t *testing.T) {
	for _, tr := range wgtest.Transports() {
		t.Run(string(tr), func(t *testing.T) { testProbeThroughWireGuard(t, tr) })
	}
}

func testProbeThroughWireGuard(t *testing.T, tr tunnel.Transport) {
	priv, pub, _ := tunnel.NewTestKey()
	srv, err := tunnel.NewTestServer(tr, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ln, err := srv.Net.ListenTCPAddrPort(netip.AddrPortFrom(tunnel.DNSv4, 80))
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Exit", "test")
		fmt.Fprint(w, `{"country":"CH"}`)
	}))
	if err := wgtest.ServeDNS(srv.Net, map[string]string{"probe.test.": "10.2.0.1"}); err != nil {
		t.Fatal(err)
	}

	ls := []proton.LogicalServer{{
		Name: "CH#1", ExitCountry: "CH", Status: 1,
		Servers: []proton.PhysicalServer{{EntryIP: srv.Endpoint.Addr().String(), Status: 1, X25519PublicKey: srv.PublicKey}},
	}}
	e := &Engine{Connector: &WireGuardConnector{PrivateKey: priv}}
	spec := Spec{
		Filter:    Filter{Countries: []string{"CH"}},
		Request:   Request{URL: "http://probe.test/"},
		Check:     Check{Status: []string{"200"}, JSON: map[string]string{"country": "^CH$"}, Headers: map[string]string{"X-Exit": "test"}},
		Port:      int(srv.Endpoint.Port()),
		Transport: string(tr),
		Attempts:  2,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	res, err := e.Run(ctx, spec, ls, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := time.Since(start)
	if res.Best == nil || res.Best.Passed != 2 || res.Best.Handshake <= 0 {
		t.Fatalf("%+v", res.Servers)
	}

	// Run again right away: the connector spaces reopenings out so the
	// server accepts the new handshake at once. A dropped handshake would
	// cost WireGuard's 5s retry, so compare with the first run rather than a
	// fixed time (the race detector makes both slower).
	start = time.Now()
	if _, err := e.Run(ctx, spec, ls, nil, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > first+3*time.Second {
		t.Fatalf("second run took %s, first %s", d, first)
	}
}

func TestEndpointFor(t *testing.T) {
	c := Candidate{
		Logical: proton.LogicalServer{Name: "CH#1"},
		Physical: proton.PhysicalServer{EntryIP: "192.0.2.1", EntryPerProtocol: map[string]*proton.ProtocolEntry{
			"WireGuardTLS": {IPv4: "192.0.2.9", Ports: []int{8443}},
			"WireGuardTCP": nil,
		}},
	}
	for _, tc := range []struct {
		transport string
		port      int
		want      string
	}{
		{"udp", 0, "192.0.2.1:51820"},
		{"udp", 443, "192.0.2.1:443"},
		{"tls", 0, "192.0.2.9:8443"},
		{"stealth", 0, "192.0.2.9:8443"},
	} {
		tr, err := ParseTransport(tc.transport)
		if err != nil {
			t.Fatal(err)
		}
		ep, err := EndpointFor(c, &Spec{Port: tc.port}, tr)
		if err != nil || ep.String() != tc.want {
			t.Errorf("%s/%d: got %v %v, want %s", tc.transport, tc.port, ep, err, tc.want)
		}
	}
	tr, _ := ParseTransport("tcp")
	if _, err := EndpointFor(c, &Spec{}, tr); err == nil {
		t.Error("tcp should be unavailable on this server")
	}
}
