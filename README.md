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
| `probe/` | Probe engine: server sampling, probing through WireGuard, ranking, domain sets |
| `account/`, `store/` | Sign-in state and WireGuard keys, kept in the macOS keychain or a 0600 file |
| `cmd/vpnprobe/` | `vpnprobe` command-line tool |
| `bridge/probecore/`, `Packages/ProbeKit/` | The probe engine as a C library (ProbeCore.xcframework) and its Swift package, shared by the macOS and iOS apps |
| `engine/` | Shared VPN engine: sessions, per-domain-set routing, probe scheduling |
| `apps/` | SwiftUI app for macOS and iOS and its packet tunnel provider |

Third-party code: [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT),
[gVisor](https://gvisor.dev) (Apache-2.0), [go-srp](https://github.com/ProtonMail/go-srp) (MIT),
[uTLS](https://github.com/refraction-networking/utls) (BSD-3-Clause).

## vpnprobe

`vpnprobe` probes a share of a country's servers with an HTTP request sent
through each server's WireGuard tunnel, then ranks them. It needs no root: the
tunnels run in user space.

Install `vpnprobe-<version>-macos.pkg` from the
[latest release](https://github.com/t0rr3sp3dr0/proton-vpn-smart-client/releases/latest).
The PKG isn't notarized, so open it with right-click > Open the first time.

```sh
vpnprobe login                       # asks for your Proton username, password and 2FA code
vpnprobe probe -country CH -url https://example.com
vpnprobe probe -country US -city "New York" -url https://example.com/api \
  -expect-status 200 -expect-json status=ok -by total -percent 30 -transport tcp
vpnprobe watch -config sets.json     # domain sets, see docs/domain-sets.md
```

What sign-in needs from you:

- Your Proton username and password, typed into your own terminal. The
  password is never stored; the session tokens and WireGuard keys are kept in
  the macOS keychain (or a 0600 file elsewhere).
- Your authenticator code, if two-factor sign-in is on. Accounts that use only
  a security key (FIDO2) can't sign in yet.
- Sometimes Proton asks for human verification: `vpnprobe login` prints a
  link, and after you finish it there you run the printed command again with
  `-hv-token`.

`vpnprobe` registers its own WireGuard key for probing, separate from the key
an app uses for the live connection, because a server treats one key as one
peer: probing the connected server with the connection's key would take over
the live tunnel.

## Releases

Every change to `VERSION` on `master` makes GitHub Actions test everything and
publish a release with the PKG, a universal binary, Linux builds and
ProbeCore.xcframework. Nothing is published by hand.
