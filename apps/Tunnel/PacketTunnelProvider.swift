import Foundation
import NetworkExtension
import os

/// The packet tunnel shared by macOS and iOS. The Go engine does the work;
/// this class sets up the system tunnel and relays the app's commands.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = Logger(subsystem: "dev.smartvpn", category: "tunnel")
    private let queue = DispatchQueue(label: "dev.smartvpn.tunnel")

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            do {
                try GoEngine.start(inExtension: true)
                // Sign the key and fetch servers while DNS still works normally.
                try GoEngine.prepare()
            } catch {
                self.log.error("prepare failed: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }
            let mtu = GoEngine.tunnelMTU
            let allowIPv6 = GoEngine.settings()?.allowIPv6 ?? false
            self.setTunnelNetworkSettings(Self.networkSettings(mtu: mtu, allowIPv6: allowIPv6)) { error in
                if let error {
                    completionHandler(error)
                    return
                }
                self.queue.async {
                    do {
                        try GoEngine.connect(mtu: mtu)
                        completionHandler(nil)
                    } catch {
                        self.log.error("connect failed: \(error.localizedDescription, privacy: .public)")
                        completionHandler(error)
                    }
                }
            }
        }
    }

    static func networkSettings(mtu: Int, allowIPv6: Bool) -> NEPacketTunnelNetworkSettings {
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.2.0.1")
        let v4 = NEIPv4Settings(addresses: ["10.2.0.2"], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [NEIPv4Route.default()]
        s.ipv4Settings = v4
        // IPv6 always enters the tunnel: carried when allowed, dropped by
        // the engine otherwise, so it never leaks around the VPN.
        let v6 = NEIPv6Settings(addresses: [allowIPv6 ? "2a07:b944::2:2" : "fd00:5650:4e::2"], networkPrefixLengths: [128])
        v6.includedRoutes = [NEIPv6Route.default()]
        s.ipv6Settings = v6
        let dns = NEDNSSettings(servers: ["10.2.0.1"])
        dns.matchDomains = [""]
        s.dnsSettings = dns
        s.mtu = NSNumber(value: mtu)
        return s
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            GoEngine.disconnect()
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async {
            let reply = GoEngine.handle(messageData)
            if let r = try? JSONDecoder().decode(EngineResponse.self, from: reply), r.reconnectNeeded == true {
                self.restart()
            }
            completionHandler?(reply)
        }
    }

    /// Rebuilds the tunnel after a change that affects every session
    /// (transport, port, IPv6, NetShield).
    private func restart() {
        reasserting = true
        GoEngine.disconnect()
        do {
            try GoEngine.prepare()
        } catch {
            log.error("restart prepare: \(error.localizedDescription, privacy: .public)")
        }
        let mtu = GoEngine.tunnelMTU
        let allowIPv6 = GoEngine.settings()?.allowIPv6 ?? false
        let sem = DispatchSemaphore(value: 0)
        setTunnelNetworkSettings(Self.networkSettings(mtu: mtu, allowIPv6: allowIPv6)) { _ in sem.signal() }
        sem.wait()
        do {
            try GoEngine.connect(mtu: mtu)
            reasserting = false
        } catch {
            log.error("restart connect: \(error.localizedDescription, privacy: .public)")
            cancelTunnelWithError(error)
        }
    }
}
