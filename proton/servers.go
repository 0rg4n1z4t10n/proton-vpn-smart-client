package proton

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

// Feature bits on a logical server.
const (
	FeatureSecureCore = 1 << 0
	FeatureTor        = 1 << 1
	FeatureP2P        = 1 << 2
	FeatureStreaming  = 1 << 3
	FeatureIPv6       = 1 << 4
)

// ProtocolEntry overrides the entry address or ports for one protocol on a
// physical server (EntryPerProtocol in the API).
type ProtocolEntry struct {
	IPv4  string `json:"IPv4"`
	Ports []int  `json:"Ports,omitempty"`
}

// PhysicalServer is one endpoint behind a logical server.
type PhysicalServer struct {
	ID               string                    `json:"ID"`
	EntryIP          string                    `json:"EntryIP"`
	ExitIP           string                    `json:"ExitIP"`
	Domain           string                    `json:"Domain"`
	Status           int                       `json:"Status"`
	Label            string                    `json:"Label,omitempty"`
	X25519PublicKey  string                    `json:"X25519PublicKey"`
	EntryPerProtocol map[string]*ProtocolEntry `json:"EntryPerProtocol,omitempty"`
}

// EntryFor returns the entry IP and override ports for a protocol key such as
// "WireGuardUDP", "WireGuardTCP", "WireGuardTLS", "OpenVPNUDP", "IKEv2".
// ok is false when the endpoint does not support that protocol.
func (p PhysicalServer) EntryFor(protocolKey string) (ip string, ports []int, ok bool) {
	if p.EntryPerProtocol != nil {
		if e, present := p.EntryPerProtocol[protocolKey]; present {
			if e == nil || e.IPv4 == "" {
				return "", nil, false
			}
			return e.IPv4, e.Ports, true
		}
		if p.EntryIP == "" {
			return "", nil, false
		}
	}
	if p.EntryIP == "" {
		return "", nil, false
	}
	return p.EntryIP, nil, true
}

// LogicalServer is one entry of the server list (e.g. "CH#12").
type LogicalServer struct {
	ID           string  `json:"ID"`
	Name         string  `json:"Name"`
	EntryCountry string  `json:"EntryCountry"`
	ExitCountry  string  `json:"ExitCountry"`
	Domain       string  `json:"Domain"`
	Tier         int     `json:"Tier"`
	Features     int     `json:"Features"`
	Region       *string `json:"Region"`
	City         string  `json:"City"`
	State        string  `json:"State,omitempty"`
	Score        float64 `json:"Score"`
	Load         int     `json:"Load"`
	Status       int     `json:"Status"`
	HostCountry  *string `json:"HostCountry,omitempty"`
	Location     struct {
		Lat  float64 `json:"Lat"`
		Long float64 `json:"Long"`
	} `json:"Location"`
	Servers []PhysicalServer `json:"Servers"`
}

// Online reports whether the logical server and at least one endpoint are up.
func (l LogicalServer) Online() bool {
	if l.Status != 1 {
		return false
	}
	for _, s := range l.Servers {
		if s.Status == 1 {
			return true
		}
	}
	return false
}

// SecureCore reports whether this is a Secure Core (multi-hop) server.
func (l LogicalServer) SecureCore() bool { return l.Features&FeatureSecureCore != 0 }

// Logicals fetches the full server list.
func (c *Client) Logicals(ctx context.Context) ([]LogicalServer, error) {
	var r struct {
		LogicalServers []LogicalServer `json:"LogicalServers"`
	}
	if err := c.Get(ctx, "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true", &r); err != nil {
		return nil, err
	}
	sort.SliceStable(r.LogicalServers, func(i, j int) bool {
		a, b := r.LogicalServers[i], r.LogicalServers[j]
		if a.ExitCountry != b.ExitCountry {
			return a.ExitCountry < b.ExitCountry
		}
		return naturalLess(a.Name, b.Name)
	})
	return r.LogicalServers, nil
}

func naturalLess(a, b string) bool {
	ai, bi := strings.LastIndex(a, "#"), strings.LastIndex(b, "#")
	if ai > 0 && bi > 0 && a[:ai] == b[:bi] {
		var x, y int
		_, e1 := sscanInt(a[ai+1:], &x)
		_, e2 := sscanInt(b[bi+1:], &y)
		if e1 == nil && e2 == nil {
			return x < y
		}
	}
	return a < b
}

func sscanInt(s string, out *int) (int, error) {
	n := 0
	if s == "" {
		return 0, errNotNum
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errNotNum
		}
		n = n*10 + int(r-'0')
	}
	*out = n
	return n, nil
}

type numErr struct{}

func (numErr) Error() string { return "not a number" }

var errNotNum = numErr{}

// ProtocolPorts lists default ports per transport.
type ProtocolPorts struct {
	UDP []int `json:"UDP"`
	TCP []int `json:"TCP"`
	TLS []int `json:"TLS"`
}

// ClientConfig is /vpn/v2/clientconfig.
type ClientConfig struct {
	DefaultPorts struct {
		OpenVPN   ProtocolPorts `json:"OpenVPN"`
		WireGuard ProtocolPorts `json:"WireGuard"`
	} `json:"DefaultPorts"`
	FeatureFlags map[string]json.RawMessage `json:"FeatureFlags"`
}

// DefaultWireGuardPorts is used when the client config is unavailable.
var DefaultWireGuardPorts = ProtocolPorts{UDP: []int{51820, 443, 88, 1224, 500, 4500}, TCP: []int{443}, TLS: []int{443}}

// DefaultOpenVPNPorts is used when the client config is unavailable.
var DefaultOpenVPNPorts = ProtocolPorts{UDP: []int{80, 51820, 4569, 1194, 5060}, TCP: []int{443, 7770, 8443}}

// ClientConfig fetches default ports and feature flags.
func (c *Client) ClientConfig(ctx context.Context) (*ClientConfig, error) {
	var r ClientConfig
	if err := c.Get(ctx, "/vpn/v2/clientconfig", &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// VPNInfo is the account's VPN plan and its OpenVPN/IKEv2 credentials.
type VPNInfo struct {
	VPN struct {
		Name       string `json:"Name"`
		Password   string `json:"Password"`
		PlanName   string `json:"PlanName"`
		PlanTitle  string `json:"PlanTitle"`
		MaxTier    int    `json:"MaxTier"`
		MaxConnect int    `json:"MaxConnect"`
	} `json:"VPN"`
	Services int `json:"Services"`
}

// VPNInfo fetches /vpn/v2.
func (c *Client) VPNInfo(ctx context.Context) (*VPNInfo, error) {
	var r VPNInfo
	if err := c.Get(ctx, "/vpn/v2", &r); err != nil {
		return nil, err
	}
	return &r, nil
}
