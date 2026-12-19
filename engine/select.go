package engine

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// Endpoint is one physical server the engine can tunnel to.
type Endpoint struct {
	Logical   string     `json:"logical"` // e.g. "CH#12"
	LogicalID string     `json:"logicalId"`
	ServerID  string     `json:"serverId"`
	Country   string     `json:"country"`
	City      string     `json:"city,omitempty"`
	Entry     netip.Addr `json:"entry"`
	Ports     []int      `json:"ports,omitempty"` // per-server override
	PublicKey string     `json:"publicKey"`
	Domain    string     `json:"domain,omitempty"`
	Score     float64    `json:"score"`
	Load      int        `json:"load"`
	Features  int        `json:"features,omitempty"`
}

// onlyP2P keeps the endpoints on P2P servers, the only ones that forward
// ports.
func onlyP2P(eps []Endpoint) []Endpoint {
	var out []Endpoint
	for _, ep := range eps {
		if ep.Features&proton.FeatureP2P != 0 {
			out = append(out, ep)
		}
	}
	return out
}

// candidates lists the endpoints a selection may use, best score first.
// Each logical server contributes its first online endpoint that supports
// the transport.
func candidates(logicals []proton.LogicalServer, sel Selection, lk link, maxTier int) []Endpoint {
	key := lk.protocolKey()
	var out []Endpoint
	for _, l := range logicals {
		if !l.Online() || l.Tier > maxTier {
			continue
		}
		if sel.Mode == ModeManual {
			if !strings.EqualFold(l.Name, sel.Server) {
				continue
			}
		} else {
			// No country means any: quick connect picks the best score.
			if sel.Country != "" && !strings.EqualFold(l.ExitCountry, sel.Country) {
				continue
			}
			if sel.City != "" && !strings.EqualFold(l.City, sel.City) {
				continue
			}
			if l.SecureCore() != sel.SecureCore {
				continue
			}
		}
		for _, s := range l.Servers {
			if s.Status != 1 || (lk.proto != ProtoOpenVPN && s.X25519PublicKey == "") {
				continue
			}
			ip, ports, ok := s.EntryFor(key)
			if !ok {
				continue
			}
			a, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			out = append(out, Endpoint{
				Logical: l.Name, LogicalID: l.ID, ServerID: s.ID,
				Country: l.ExitCountry, City: l.City,
				Entry: a, Ports: ports, PublicKey: s.X25519PublicKey, Domain: s.Domain,
				Score: l.Score, Load: l.Load, Features: l.Features,
			})
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score < out[j].Score })
	return out
}

// errNoServer means nothing matched a selection.
func errNoServer(sel Selection) error {
	if sel.Mode == ModeManual {
		return fmt.Errorf("server %s is offline, not in your plan, or lacks this transport", sel.Server)
	}
	if sel.Country == "" {
		return fmt.Errorf("no online server for this transport and plan")
	}
	return fmt.Errorf("no online server in %s for this transport and plan", sel.Country)
}

// portFor picks the port for an endpoint and transport.
func portFor(ep Endpoint, tr tunnel.Transport, override int, defaults proton.ProtocolPorts) int {
	if override > 0 {
		return override
	}
	if len(ep.Ports) > 0 {
		return ep.Ports[0]
	}
	var list []int
	switch tr {
	case tunnel.TCP:
		list = defaults.TCP
	case tunnel.TLS:
		list = defaults.TLS
	default:
		list = defaults.UDP
	}
	if len(list) > 0 {
		return list[0]
	}
	return 443
}
