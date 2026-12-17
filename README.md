# proton-vpn-smart-client

A WireGuard client for Proton VPN on macOS and iOS (tvOS later) where you choose
the protocol, the transport (UDP, TCP or TLS) and the server, or let a probe
HTTP request pick the best server in a country. Domain sets can each be routed
through their own server, re-probed on a schedule.

Not affiliated with Proton AG.

## Layout

| Path | What |
| --- | --- |
| `proton/` | Proton VPN API client: SRP sign-in with 2FA, server list, client config, WireGuard certificates |
| `tunnel/` | WireGuard tunnels over UDP, TCP or TLS; user-space (netstack) tunnels for probing |
| `probe/`, `cmd/pvpn-probe/` | Probe engine and command-line tool (probe thread) |
| `engine/` | Shared VPN engine: sessions, per-domain-set routing, probe scheduling |
| `apps/` | SwiftUI app for macOS and iOS and its packet tunnel provider |

Third-party code: [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT),
[gVisor](https://gvisor.dev) (Apache-2.0), [go-srp](https://github.com/ProtonMail/go-srp) (MIT),
[uTLS](https://github.com/refraction-networking/utls) (BSD-3-Clause).
