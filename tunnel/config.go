// Package tunnel brings up WireGuard tunnels to Proton servers over UDP, TCP
// or TLS ("Stealth"). A system tunnel carries the Mac's traffic through a utun
// interface; a netstack tunnel lives entirely in user space and is used to
// probe servers without touching the system's routes.
package tunnel

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Transport is how WireGuard packets travel to the server.
type Transport string

const (
	UDP Transport = "udp"
	TCP Transport = "tcp"
	TLS Transport = "tls"
)

// Valid reports whether t is a known transport.
func (t Transport) Valid() bool { return t == UDP || t == TCP || t == TLS }

// ProtocolKey is the key Proton uses in EntryPerProtocol for this transport.
func (t Transport) ProtocolKey() string {
	switch t {
	case TCP:
		return "WireGuardTCP"
	case TLS:
		return "WireGuardTLS"
	default:
		return "WireGuardUDP"
	}
}

// Proton's fixed in-tunnel addressing.
var (
	ClientIPv4 = netip.MustParseAddr("10.2.0.2")
	ClientIPv6 = netip.MustParseAddr("2a07:b944::2:2")
	DNSv4      = netip.MustParseAddr("10.2.0.1")
	DNSv6      = netip.MustParseAddr("2a07:b944::2:1")
)

// DefaultMTU fits WireGuard over common paths.
const DefaultMTU = 1420

// Config describes one WireGuard tunnel to one physical server.
type Config struct {
	PrivateKey      [32]byte       // client X25519 private key
	ServerPublicKey string         // base64 X25519 key from the server list
	Endpoint        netip.AddrPort // entry IP and port
	Transport       Transport
	MTU             int
	Keepalive       time.Duration
	IPv6            bool
	// ServerName labels logs (e.g. "CH#12").
	ServerName string
}

func (c Config) mtu() int {
	if c.MTU > 0 {
		return c.MTU
	}
	if c.Transport == TCP || c.Transport == TLS {
		return 1380
	}
	return DefaultMTU
}

// uapi renders the config for device.IpcSet.
func (c Config) uapi() (string, error) {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.ServerPublicKey))
	if err != nil || len(pub) != 32 {
		return "", fmt.Errorf("server public key: invalid")
	}
	if !c.Endpoint.IsValid() {
		return "", fmt.Errorf("endpoint: invalid")
	}
	ka := int(c.Keepalive / time.Second)
	if ka == 0 {
		ka = 25
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(c.PrivateKey[:]))
	fmt.Fprintf(&b, "replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(pub))
	fmt.Fprintf(&b, "endpoint=%s\n", c.Endpoint.String())
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", ka)
	fmt.Fprintf(&b, "replace_allowed_ips=true\n")
	fmt.Fprintf(&b, "allowed_ip=0.0.0.0/0\n")
	fmt.Fprintf(&b, "allowed_ip=::/0\n")
	return b.String(), nil
}

func (c Config) allowedSources() string {
	if c.IPv6 {
		return ClientIPv4.String() + "," + ClientIPv6.String()
	}
	return ClientIPv4.String()
}
