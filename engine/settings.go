// Package engine is the shared VPN core used by the macOS and iOS packet
// tunnel providers and by the macOS helper daemon. It keeps one WireGuard
// session per server in use and routes each domain set's traffic through its
// own server, choosing servers manually, by Proton's score, or by a probe.
package engine

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// SelectionMode says how a server is chosen.
type SelectionMode string

const (
	// ModeManual uses the named logical server (e.g. "CH#12").
	ModeManual SelectionMode = "manual"
	// ModeFastest uses the online server with the best Proton score in the country.
	ModeFastest SelectionMode = "fastest"
	// ModeProbe samples a share of the country's servers with an HTTP probe
	// and uses the best one, re-probing on an interval.
	ModeProbe SelectionMode = "probe"
	// ModeDirect skips the VPN. A domain set in this mode goes straight to
	// the network while everything else uses the VPN; with the default
	// route in this mode, only the domain sets use the VPN.
	ModeDirect SelectionMode = "direct"
)

// ProbeSpec is the HTTP request used to rank servers and how to judge it.
type ProbeSpec struct {
	Method  string            `json:"method,omitempty"` // default GET
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// ExpectStatus lists accepted status codes; empty accepts 200-399.
	ExpectStatus []int `json:"expectStatus,omitempty"`
	// BodyContains, when set, must appear in the response body.
	BodyContains string `json:"bodyContains,omitempty"`
	// RankBy is "latency" (default): lowest time to the full response wins.
	RankBy string `json:"rankBy,omitempty"`
	// SamplePercent of the country's eligible servers to probe (1-100, default 50).
	SamplePercent int `json:"samplePercent,omitempty"`
	// Concurrency is how many servers are probed at once (default 8).
	Concurrency int `json:"concurrency,omitempty"`
	// TimeoutSeconds per server (default 10).
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
	// IntervalMinutes between re-probes; 0 probes only when connecting.
	IntervalMinutes int `json:"intervalMinutes,omitempty"`
	// SwitchMarginPercent: a new server must be this much faster to replace
	// the current one (default 20), so routes don't flap.
	SwitchMarginPercent int `json:"switchMarginPercent,omitempty"`
}

// Normalized fills defaults.
func (p ProbeSpec) Normalized() ProbeSpec {
	if p.Method == "" {
		p.Method = "GET"
	}
	if p.SamplePercent <= 0 || p.SamplePercent > 100 {
		p.SamplePercent = 50
	}
	if p.Concurrency <= 0 {
		p.Concurrency = 8
	}
	if p.TimeoutSeconds <= 0 {
		p.TimeoutSeconds = 10
	}
	if p.RankBy == "" {
		p.RankBy = "latency"
	}
	if p.SwitchMarginPercent <= 0 {
		p.SwitchMarginPercent = 20
	}
	return p
}

// Selection chooses a server for the default route or a domain set.
type Selection struct {
	Mode    SelectionMode `json:"mode"`
	Country string        `json:"country,omitempty"` // ISO code, e.g. "CH"
	City    string        `json:"city,omitempty"`    // optional filter
	Server  string        `json:"server,omitempty"`  // logical name for manual mode
	// SecureCore allows Secure Core servers (excluded by default).
	SecureCore bool       `json:"secureCore,omitempty"`
	Probe      *ProbeSpec `json:"probe,omitempty"`
}

// Validate checks the selection.
func (s Selection) Validate() error {
	switch s.Mode {
	case ModeManual:
		if s.Server == "" {
			return fmt.Errorf("manual selection needs a server")
		}
	case ModeFastest:
		// No country: the best server anywhere in the plan.
	case ModeDirect:
	case ModeProbe:
		if s.Country == "" {
			return fmt.Errorf("probe selection needs a country")
		}
		if s.Probe == nil || s.Probe.URL == "" {
			return fmt.Errorf("probe selection needs a probe URL")
		}
	default:
		return fmt.Errorf("unknown selection mode %q", s.Mode)
	}
	return nil
}

// DomainSet routes the listed domains (and their subdomains) through its
// own server.
type DomainSet struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	// CIDRs are address rules ("203.0.113.0/24", "2001:db8::/32" or a
	// single address): traffic to them follows the set whatever name it
	// came from, and before any domain rule.
	CIDRs     []string  `json:"cidrs,omitempty"`
	Selection Selection `json:"selection"`
	Enabled   bool      `json:"enabled"`
}

// prefixes parses the set's address rules.
func (d DomainSet) prefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, c := range d.CIDRs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			a, err := netip.ParseAddr(c)
			if err != nil {
				return nil, fmt.Errorf("address rule %q: %w", c, err)
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("address rule %q: %w", c, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Settings is everything the user configures.
type Settings struct {
	// Protocol is "wireguard" or "openvpn".
	Protocol  string           `json:"protocol"`
	Transport tunnel.Transport `json:"transport"`
	// Port overrides the transport's default port; 0 uses Proton's defaults.
	Port       int         `json:"port,omitempty"`
	Default    Selection   `json:"default"`
	DomainSets []DomainSet `json:"domainSets,omitempty"`
	// BlockIPv6 drops IPv6 traffic so it cannot leak outside the tunnel (default true).
	AllowIPv6 bool `json:"allowIPv6,omitempty"`
	// NetShieldLevel 0 off, 1 malware, 2 malware+ads+trackers.
	NetShieldLevel int `json:"netShieldLevel,omitempty"`
	// VPNAccelerator is Proton's VPN Accelerator; nil means on, Proton's
	// default.
	VPNAccelerator *bool `json:"vpnAccelerator,omitempty"`
	// PortForwarding asks Proton for a forwarded port with NAT-PMP. It needs
	// a paid plan and a P2P server; with it on, the default route only uses
	// P2P servers.
	PortForwarding bool `json:"portForwarding,omitempty"`
	// Proxies are local SOCKS5 and HTTP proxies that follow these rules.
	Proxies []Proxy `json:"proxies,omitempty"`
}

// accelerator reports whether VPN Accelerator is on.
func (s Settings) accelerator() bool { return s.VPNAccelerator == nil || *s.VPNAccelerator }

// certFeatures are the features the connection's certificate carries.
func (s Settings) certFeatures() proton.CertificateFeatures {
	ns, acc, pf := s.NetShieldLevel, s.accelerator(), s.PortForwarding
	return proton.CertificateFeatures{NetShieldLevel: &ns, SplitTCP: &acc, PortForwarding: &pf}
}

// featureKey changes whenever the certificate needs other features.
func (s Settings) featureKey() string {
	return fmt.Sprintf("ns=%d acc=%t pf=%t", s.NetShieldLevel, s.accelerator(), s.PortForwarding)
}

// DefaultSettings returns a working starting point.
func DefaultSettings() Settings {
	return Settings{
		Protocol:  "wireguard",
		Transport: tunnel.UDP,
		Default:   Selection{Mode: ModeFastest, Country: "CH"},
	}
}

// Validate checks the settings.
func (s Settings) Validate() error {
	switch s.Protocol {
	case "", ProtoWireGuard:
		if s.Transport != "" && !s.Transport.Valid() {
			return fmt.Errorf("unknown transport %q", s.Transport)
		}
	case ProtoOpenVPN:
		if s.Transport != "" && s.Transport != tunnel.UDP && s.Transport != tunnel.TCP {
			return fmt.Errorf("OpenVPN runs over udp or tcp, not %q", s.Transport)
		}
	default:
		return fmt.Errorf("protocol %q is not supported", s.Protocol)
	}
	if err := s.Default.Validate(); err != nil {
		return fmt.Errorf("default: %w", err)
	}
	pseen := map[string]bool{}
	for _, p := range s.Proxies {
		if p.ID == "" || pseen[p.ID] {
			return fmt.Errorf("proxy: missing or duplicate id %q", p.ID)
		}
		pseen[p.ID] = true
		if err := p.Validate(s.DomainSets); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, d := range s.DomainSets {
		if d.ID == "" || seen[d.ID] {
			return fmt.Errorf("domain set %q: missing or duplicate id", d.Name)
		}
		seen[d.ID] = true
		if !d.Enabled {
			continue
		}
		if len(d.Domains) == 0 && len(d.CIDRs) == 0 {
			return fmt.Errorf("domain set %q has no domains or address rules", d.Name)
		}
		if _, err := d.prefixes(); err != nil {
			return fmt.Errorf("domain set %q: %w", d.Name, err)
		}
		if err := d.Selection.Validate(); err != nil {
			return fmt.Errorf("domain set %q: %w", d.Name, err)
		}
	}
	return nil
}

// Protocols.
const (
	ProtoWireGuard = "wireguard"
	ProtoOpenVPN   = "openvpn"
)

func (s Settings) protocol() string {
	if s.Protocol == "" {
		return ProtoWireGuard
	}
	return s.Protocol
}

// link is the protocol and transport a connection uses.
type link struct {
	proto string
	tr    tunnel.Transport
}

func (s Settings) link() link { return link{s.protocol(), s.transport()} }

// protocolKey is the server list key for servers that accept this link.
func (l link) protocolKey() string {
	if l.proto == ProtoOpenVPN {
		if l.tr == tunnel.TCP {
			return "OpenVPNTCP"
		}
		return "OpenVPNUDP"
	}
	return l.tr.ProtocolKey()
}

func (s Settings) transport() tunnel.Transport {
	if s.Transport == "" {
		return tunnel.UDP
	}
	return s.Transport
}

// normalizeDomain lower-cases and strips "*." and trailing dots.
func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	return strings.TrimSuffix(d, ".")
}

// domainMatcher maps names to domain set IDs by longest suffix.
type domainMatcher struct{ suffix map[string]string }

func newDomainMatcher(sets []DomainSet) *domainMatcher {
	m := &domainMatcher{suffix: map[string]string{}}
	for _, s := range sets {
		if !s.Enabled {
			continue
		}
		for _, d := range s.Domains {
			if n := normalizeDomain(d); n != "" {
				m.suffix[n] = s.ID
			}
		}
	}
	return m
}

// match returns the set for name, or "" for the default route.
func (m *domainMatcher) match(name string) string {
	name = normalizeDomain(name)
	for name != "" {
		if id, ok := m.suffix[name]; ok {
			return id
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
	}
	return ""
}

// usesProbe reports whether any route picks its server by probe.
func (s Settings) usesProbe() bool {
	if s.Default.Mode == ModeProbe {
		return true
	}
	for _, d := range s.DomainSets {
		if d.Enabled && d.Selection.Mode == ModeProbe {
			return true
		}
	}
	return false
}

// NetworkPlan tells a host how to set up the system's routes and DNS.
type NetworkPlan struct {
	// FullTunnel sends all traffic and DNS to the tunnel; host routes then
	// take direct sets' addresses around it. Without it, only the tunnel's
	// DNS address and the host routes for domain sets lead into the
	// tunnel, and only TunnelDomains are resolved there.
	FullTunnel    bool     `json:"fullTunnel"`
	TunnelDomains []string `json:"tunnelDomains,omitempty"`
	// BypassRoutes (full tunnel) go around the tunnel, and TunnelRoutes
	// (otherwise) into it: the address rules of the sets that differ from
	// the default.
	BypassRoutes []string `json:"bypassRoutes,omitempty"`
	TunnelRoutes []string `json:"tunnelRoutes,omitempty"`
}

// Plan returns how hosts route traffic for these settings.
func (s Settings) Plan() NetworkPlan {
	p := NetworkPlan{FullTunnel: s.Default.Mode != ModeDirect}
	for _, d := range s.DomainSets {
		if !d.Enabled || (d.Selection.Mode == ModeDirect) != p.FullTunnel {
			continue
		}
		ps, _ := d.prefixes()
		for _, pr := range ps {
			if p.FullTunnel {
				p.BypassRoutes = append(p.BypassRoutes, pr.String())
			} else {
				p.TunnelRoutes = append(p.TunnelRoutes, pr.String())
			}
		}
	}
	if p.FullTunnel {
		return p
	}
	seen := map[string]bool{}
	for _, d := range s.DomainSets {
		if !d.Enabled || d.Selection.Mode == ModeDirect {
			continue
		}
		for _, dom := range d.Domains {
			if n := normalizeDomain(dom); n != "" && !seen[n] {
				seen[n] = true
				p.TunnelDomains = append(p.TunnelDomains, n)
			}
		}
	}
	return p
}

func samePlan(a, b NetworkPlan) bool {
	return a.FullTunnel == b.FullTunnel && strings.Join(a.TunnelDomains, ",") == strings.Join(b.TunnelDomains, ",") &&
		strings.Join(a.BypassRoutes, ",") == strings.Join(b.BypassRoutes, ",") && strings.Join(a.TunnelRoutes, ",") == strings.Join(b.TunnelRoutes, ",")
}
