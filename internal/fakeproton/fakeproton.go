// Package fakeproton runs stand-ins for Proton's API and VPN servers, for
// tests of the engine and the macOS helper.
package fakeproton

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// Server is a WireGuard server reached over Proton's TCP framing on
// 127.0.0.1. Inside the tunnel it answers HTTP on 10.2.0.1:80 with its name
// and the given status, and DNS on 10.2.0.1:53 with 10.2.0.1 for every A
// query.
type Server struct {
	Name, Country string
	*tunnel.TestServer
	close []func()
}

// StartServer starts a server that accepts the given client key.
func StartServer(name, country string, status int, clientPub []byte) (*Server, error) {
	ts, err := tunnel.NewTestServer(tunnel.TCP, clientPub)
	if err != nil {
		return nil, err
	}
	s := &Server{Name: name, Country: country, TestServer: ts, close: []func(){ts.Close}}
	ln, err := ts.Net.ListenTCPAddrPort(netip.AddrPortFrom(tunnel.DNSv4, 80))
	if err != nil {
		s.Close()
		return nil, err
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, name)
	})}
	go hs.Serve(ln)
	s.close = append(s.close, func() { hs.Close() })
	pc, err := ts.Net.ListenUDPAddrPort(netip.AddrPortFrom(tunnel.DNSv4, 53))
	if err != nil {
		s.Close()
		return nil, err
	}
	s.close = append(s.close, func() { pc.Close() })
	go dnsLoop(pc)
	np, err := ts.Net.ListenUDPAddrPort(netip.AddrPortFrom(tunnel.DNSv4, 5351))
	if err != nil {
		s.Close()
		return nil, err
	}
	s.close = append(s.close, func() { np.Close() })
	go natpmpLoop(np)
	return s, nil
}

// Close stops the server.
func (s *Server) Close() {
	for i := len(s.close) - 1; i >= 0; i-- {
		s.close[i]()
	}
}

// ForwardedPort is the public port the fake NAT-PMP gateway hands out.
const ForwardedPort = 40001

// natpmpLoop answers NAT-PMP mapping requests (RFC 6886) with ForwardedPort.
func natpmpLoop(pc net.PacketConn) {
	buf := make([]byte, 64)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 || buf[0] != 0 || (buf[1] != 1 && buf[1] != 2) {
			continue
		}
		out := make([]byte, 16)
		out[1] = buf[1] + 128
		binary.BigEndian.PutUint32(out[4:], 1)
		copy(out[8:10], buf[4:6])
		binary.BigEndian.PutUint16(out[10:], ForwardedPort)
		copy(out[12:16], buf[8:12])
		pc.WriteTo(out, addr)
	}
}

func dnsLoop(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		// Only the tests' own names (under .test) resolve. Answering every
		// name let the CI runner's background lookups (Apple's services)
		// map 10.2.0.1 to the default set between a test's lookup and its
		// request, so the request went to the wrong server.
		ours := strings.HasSuffix(strings.ToLower(q.Name.String()), ".test.")
		hdr := dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}
		if !ours {
			hdr.RCode = dnsmessage.RCodeNameError
		}
		b := dnsmessage.NewBuilder(nil, hdr)
		b.StartQuestions()
		b.Question(q)
		b.StartAnswers()
		if ours && q.Type == dnsmessage.TypeA {
			b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: tunnel.DNSv4.As4()})
		}
		out, _ := b.Finish()
		pc.WriteTo(out, addr)
	}
}

// NewAPI serves the Proton endpoints the engine uses, listing the given
// servers in order of score (first is best). It accepts any session.
func NewAPI(servers []*Server) *httptest.Server { return NewAPIWith(servers, nil) }

// APIOptions changes how the fake API behaves.
type APIOptions struct {
	// CertCalls counts certificate requests.
	CertCalls atomic.Int64
	// CertStatus, when set, picks the HTTP status of each certificate
	// request; anything but 200 fails it with Retry-After: 1.
	CertStatus func() int
	// IssueCert, when set, turns the request's public key PEM into the
	// certificate PEM the reply carries (OpenVPN tests need a real one).
	IssueCert func(publicKeyPEM string) (string, error)
	// OpenVPN lists extra servers that only speak OpenVPN.
	OpenVPN []OpenVPNServer
}

// OpenVPNServer is an OpenVPN-only entry in the fake server list.
type OpenVPNServer struct {
	Name, Country, Domain string
	Addr                  netip.AddrPort
	TCP                   bool
}

// NewAPIWith is NewAPI with options (nil for none).
func NewAPIWith(servers []*Server, o *APIOptions) *httptest.Server {
	if o == nil {
		o = &APIOptions{}
	}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v map[string]any) {
		v["Code"] = 1000
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/vpn/v1/certificate", func(w http.ResponseWriter, r *http.Request) {
		o.CertCalls.Add(1)
		if o.CertStatus != nil {
			if st := o.CertStatus(); st != http.StatusOK {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(st)
				json.NewEncoder(w).Encode(map[string]any{"Code": 2028, "Error": "slow down"})
				return
			}
		}
		cert := "x"
		if o.IssueCert != nil {
			var req struct{ ClientPublicKey string }
			json.NewDecoder(r.Body).Decode(&req)
			c, err := o.IssueCert(req.ClientPublicKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			cert = c
		}
		reply(w, map[string]any{"Certificate": cert, "ExpirationTime": time.Now().Add(7 * 24 * time.Hour).Unix(), "RefreshTime": time.Now().Add(24 * time.Hour).Unix()})
	})
	mux.HandleFunc("/vpn/v2", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"VPN": map[string]any{"PlanName": "vpnplus", "PlanTitle": "VPN Plus", "MaxTier": 2}})
	})
	mux.HandleFunc("/vpn/v2/clientconfig", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"DefaultPorts": map[string]any{"WireGuard": map[string]any{"UDP": []int{51820}, "TCP": []int{443}, "TLS": []int{443}}}})
	})
	mux.HandleFunc("/vpn/v1/logicals", func(w http.ResponseWriter, r *http.Request) {
		var list []map[string]any
		for i, s := range servers {
			ep := s.Endpoint
			list = append(list, map[string]any{
				"ID": s.Name, "Name": s.Name, "EntryCountry": s.Country, "ExitCountry": s.Country,
				"Tier": 2, "Status": 1, "Score": float64(i), "Load": 10, "Features": proton.FeatureP2P,
				"Servers": []map[string]any{{
					"ID": s.Name + "-1", "EntryIP": ep.Addr().String(), "Status": 1, "X25519PublicKey": s.PublicKey,
					"EntryPerProtocol": map[string]any{"WireGuardTCP": map[string]any{"IPv4": ep.Addr().String(), "Ports": []int{int(ep.Port())}}},
				}},
			})
		}
		for _, s := range o.OpenVPN {
			key := "OpenVPNUDP"
			if s.TCP {
				key = "OpenVPNTCP"
			}
			list = append(list, map[string]any{
				"ID": s.Name, "Name": s.Name, "EntryCountry": s.Country, "ExitCountry": s.Country,
				"Tier": 2, "Status": 1, "Score": float64(len(list)), "Load": 10, "Features": proton.FeatureP2P,
				"Servers": []map[string]any{{
					"ID": s.Name + "-1", "EntryIP": s.Addr.Addr().String(), "Status": 1, "Domain": s.Domain,
					"EntryPerProtocol": map[string]any{key: map[string]any{"IPv4": s.Addr.Addr().String(), "Ports": []int{int(s.Addr.Port())}}},
				}},
			})
		}
		reply(w, map[string]any{"LogicalServers": list})
	})
	mux.HandleFunc("/auth/v4", func(w http.ResponseWriter, r *http.Request) { reply(w, map[string]any{}) })
	return httptest.NewServer(mux)
}
