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
| `apps/` | One SwiftUI app for macOS and iOS and its packet tunnel provider (XcodeGen spec in `apps/project.yml`) |
| `cmd/libsmartvpn/` | The engine as a C library (SmartVPNCore.xcframework) for the app and its tunnel extension |
| `cmd/smartvpnd/` | macOS helper daemon that runs the tunnel without a signed Network Extension |
| `packaging/`, `scripts/` | PKG, DMG and IPA builds |

Third-party code: [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT),
[gVisor](https://gvisor.dev) (Apache-2.0), [go-srp](https://github.com/ProtonMail/go-srp) (MIT),
[uTLS](https://github.com/refraction-networking/utls) (BSD-3-Clause).

## SmartVPN app

A menu bar app on macOS and an app on iOS, from the same Swift sources.

- **Connection:** WireGuard over UDP, TCP or TLS (Proton's Stealth), a port,
  NetShield, and IPv6 on or off.
- **Server for everything else:** the fastest by Proton's score, a server you
  pick, or the best by probe in a country or city.
- **Probe:** an HTTP request sent through each sampled server's own WireGuard
  tunnel (50% of the country's servers by default), with the accepted status
  codes, text the response must contain, a timeout, how often to re-probe and
  how much faster a server must be before traffic moves to it. "Run probe
  now" shows each server's result.
- **Domain sets:** lists of domains, each sent through its own server, chosen
  the same three ways. See [docs/domain-sets.md](docs/domain-sets.md).

### Install on macOS

Install `SmartVPN-<version>-macos.pkg` from the
[latest release](https://github.com/0rg4n1z4t10n/proton-vpn-smart-client/releases/latest)
(right-click > Open the first time, as it isn't notarized). It puts
SmartVPN in Applications and starts a small helper (`smartvpnd`) as root, which
creates the tunnel, its routes and DNS. The app talks to the helper over a
socket only admin users can open. Sign in from the app with your Proton
account; the password goes straight to Proton and is never stored.

To remove it: `sudo sh /Volumes/SmartVPN*/uninstall.sh` from the DMG, or run
the same commands from `packaging/macos/uninstall.sh`.

### Install on iOS

`SmartVPN-<version>-ios-unsigned.ipa` needs your signature and an ad hoc
profile; see [docs/signing.md](docs/signing.md).

### How domain sets are routed

All traffic goes into one tunnel interface. The engine answers DNS for it:
a lookup of a name in a set goes out through that set's server, and the
addresses in the answer are then sent through the same server. Everything
else uses the default server. Servers shared by several routes share one
WireGuard session. When a re-probe finds a better server, new connections move
to it; connections already open on the old one break, as with any server
change. Limits:

- Apps that use their own encrypted DNS (DNS over HTTPS, iCloud Private Relay,
  some browsers' secure DNS) bypass sets; their traffic uses the default
  server.
- When two sets resolve to the same address (shared CDNs), the most recent
  lookup decides where that address goes.
- Probes use a second key registered with Proton, so probing the server
  you're connected to doesn't disturb the live tunnel.

## vpnprobe

`vpnprobe` probes a share of a country's servers with an HTTP request sent
through each server's WireGuard tunnel, then ranks them. It needs no root: the
tunnels run in user space.

Install `vpnprobe-<version>-macos.pkg` from the
[latest release](https://github.com/0rg4n1z4t10n/proton-vpn-smart-client/releases/latest).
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

Add `-protocol openvpn-udp` (or `openvpn-tcp`, `ikev2`, `wireguard-tls`...) to
pick among servers that take that protocol. Probes always travel over
WireGuard to the same machine, so the exit is the same, and the result shows
the machine's entry address for the protocol you chose.

Keys are made once and kept. Each key's certificate is reused until Proton
says to renew it, requests to Proton are spaced at least 10 seconds apart, and
when Proton answers "too many requests" the tool waits as long as Proton asks
(or backs off, doubling up to an hour) and keeps using a still-valid
certificate meanwhile.

`vpnprobe` registers its own WireGuard key for probing, separate from the key
an app uses for the live connection, because a server treats one key as one
peer: probing the connected server with the connection's key would take over
the live tunnel.

## Releases

Every change to `VERSION` on `master` makes GitHub Actions test everything and
publish a release with the SmartVPN PKG, DMG and iOS IPA, the vpnprobe PKG, a
universal binary, Linux builds and ProbeCore.xcframework. Nothing is published
by hand. Every push also builds the apps and runs the macOS helper end to end
(real tunnel interface, routes and DNS) on GitHub's macOS runners.
