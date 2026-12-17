import Foundation
import NetworkExtension
import os

/// The packet tunnel shared by macOS and iOS. The Go engine does the work;
/// this class sets up the system tunnel and relays the app's commands.
///
/// Routes follow the engine's plan. With a full tunnel everything goes in
/// and domain sets that skip the VPN get routes around it, one address at
/// a time as their names are resolved. When only domain sets use the VPN,
/// just the tunnel's DNS address and the sets' addresses go in, and only
/// the sets' names are resolved through the tunnel.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = Logger(subsystem: "dev.smartvpn", category: "tunnel")
    private let queue = DispatchQueue(label: "dev.smartvpn.tunnel")

    /// The provider the engine's route callback talks to.
    private static weak var current: PacketTunnelProvider?

    private let routeLock = NSLock()
    private var plan = NetworkPlan()
    private var mtu = 1420
    private var allowIPv6 = false
    /// Single addresses routed around the tunnel (full tunnel) or into it.
    private var hostRoutes = Set<String>()

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        Self.current = self
        queue.async {
            do {
                try GoEngine.start(inExtension: true)
                GoEngine.setRoutesCallback(PacketTunnelProvider.routesCallback)
                // Sign the key and fetch servers while DNS still works normally.
                try GoEngine.prepare()
            } catch {
                self.log.error("prepare failed: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }
            self.loadPlan()
            self.setTunnelNetworkSettings(self.networkSettings()) { error in
                if let error {
                    completionHandler(error)
                    return
                }
                self.queue.async {
                    do {
                        try GoEngine.connect(mtu: self.mtu)
                        completionHandler(nil)
                    } catch {
                        self.log.error("connect failed: \(error.localizedDescription, privacy: .public)")
                        completionHandler(error)
                    }
                }
            }
        }
    }

    private func loadPlan() {
        routeLock.lock()
        plan = GoEngine.plan()
        mtu = GoEngine.tunnelMTU
        allowIPv6 = GoEngine.settings()?.allowIPv6 ?? false
        hostRoutes = []
        routeLock.unlock()
    }

    /// The tunnel's network settings for the current plan and host routes.
    private func networkSettings() -> NEPacketTunnelNetworkSettings {
        routeLock.lock()
        defer { routeLock.unlock() }
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.2.0.1")
        let v4 = NEIPv4Settings(addresses: ["10.2.0.2"], subnetMasks: ["255.255.255.255"])
        let v6 = NEIPv6Settings(addresses: [allowIPv6 ? "2a07:b944::2:2" : "fd00:5650:4e::2"], networkPrefixLengths: [128])
        let hosts4 = hostRoutes.filter { !$0.contains(":") }.sorted().map { NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255") }
        let hosts6 = hostRoutes.filter { $0.contains(":") }.sorted().map { NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128) }
        let dns = NEDNSSettings(servers: ["10.2.0.1"])
        if plan.fullTunnel {
            v4.includedRoutes = [NEIPv4Route.default()]
            v4.excludedRoutes = hosts4
            // IPv6 always enters the tunnel: carried when allowed, dropped
            // by the engine otherwise, so it never leaks around the VPN.
            v6.includedRoutes = [NEIPv6Route.default()]
            v6.excludedRoutes = hosts6
            dns.matchDomains = [""]
        } else {
            v4.includedRoutes = [NEIPv4Route(destinationAddress: "10.2.0.1", subnetMask: "255.255.255.255")] + hosts4
            v6.includedRoutes = hosts6
            dns.matchDomains = plan.tunnelDomains ?? []
            dns.matchDomainsNoSearch = true
        }
        s.ipv4Settings = v4
        s.ipv6Settings = v6
        s.dnsSettings = dns
        s.mtu = NSNumber(value: mtu)
        return s
    }

    /// Called by the engine on its own thread before it hands a DNS answer
    /// to the system, so it waits until the new routes are applied.
    private static let routesCallback: @convention(c) (UnsafePointer<CChar>?) -> Int32 = { json in
        guard let json, let me = PacketTunnelProvider.current,
              let change = try? JSONDecoder().decode(RouteChange.self, from: Data(String(cString: json).utf8))
        else { return -1 }
        return me.applyRoutes(change) ? 0 : -1
    }

    private struct RouteChange: Decodable {
        var add: [String]
        var remove: [String]
    }

    private func applyRoutes(_ change: RouteChange) -> Bool {
        routeLock.lock()
        let before = hostRoutes
        hostRoutes.subtract(change.remove)
        hostRoutes.formUnion(change.add)
        let changed = hostRoutes != before
        routeLock.unlock()
        if !changed { return true }
        let sem = DispatchSemaphore(value: 0)
        var failed = false
        setTunnelNetworkSettings(networkSettings()) { error in
            if let error {
                self.log.error("update routes: \(error.localizedDescription, privacy: .public)")
                failed = true
            }
            sem.signal()
        }
        if sem.wait(timeout: .now() + 10) == .timedOut { return false }
        return !failed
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
    /// (protocol, transport, port, IPv6, NetShield) or the routing plan.
    private func restart() {
        reasserting = true
        GoEngine.disconnect()
        do {
            try GoEngine.prepare()
        } catch {
            log.error("restart prepare: \(error.localizedDescription, privacy: .public)")
        }
        loadPlan()
        let sem = DispatchSemaphore(value: 0)
        setTunnelNetworkSettings(networkSettings()) { _ in sem.signal() }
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
