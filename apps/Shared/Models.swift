import Foundation

// These types mirror the engine's JSON (engine/settings.go, status.go,
// commands.go). Optional fields match Go's omitempty.

enum SelectionMode: String, Codable, CaseIterable, Identifiable {
    case fastest, probe, manual, direct
    var id: String { rawValue }
    var label: String {
        switch self {
        case .fastest: return "Fastest by Proton score"
        case .probe: return "Best by Probe"
        case .manual: return "Pick a server"
        case .direct: return "No VPN"
        }
    }
}

/// How the tunnel sets up routes and DNS (engine.NetworkPlan).
struct NetworkPlan: Codable, Equatable {
    /// Everything goes through the tunnel; direct domain sets get routes
    /// around it. Otherwise only domain sets use the VPN.
    var fullTunnel: Bool = true
    var tunnelDomains: [String]?
    /// Address rules that go around the tunnel (full tunnel) or into it.
    var bypassRoutes: [String]?
    var tunnelRoutes: [String]?
}

enum Transport: String, Codable, CaseIterable, Identifiable {
    case udp, tcp, tls
    var id: String { rawValue }
    /// The transports a protocol can use: OpenVPN has no Stealth mode.
    static func choices(for proto: String) -> [Transport] {
        proto == VPNProtocol.openVPN.rawValue ? [.udp, .tcp] : allCases
    }
    var label: String {
        switch self {
        case .udp: return "UDP"
        case .tcp: return "TCP"
        case .tls: return "TLS (Stealth)"
        }
    }
}

enum VPNProtocol: String, CaseIterable, Identifiable {
    case wireGuard = "wireguard"
    case openVPN = "openvpn"
    var id: String { rawValue }
    var label: String {
        switch self {
        case .wireGuard: return "WireGuard"
        case .openVPN: return "OpenVPN"
        }
    }
}

struct ProbeSpec: Codable, Equatable {
    var method: String?
    var url: String = ""
    var headers: [String: String]?
    var body: String?
    var expectStatus: [Int]?
    var bodyContains: String?
    var rankBy: String?
    var samplePercent: Int?
    var concurrency: Int?
    var timeoutSeconds: Int?
    var intervalMinutes: Int?
    var switchMarginPercent: Int?
}

struct Selection: Codable, Equatable {
    var mode: SelectionMode = .fastest
    var country: String?
    var city: String?
    var server: String?
    var secureCore: Bool?
    var probe: ProbeSpec?
}

struct DomainSet: Codable, Equatable, Identifiable {
    var id: String
    var name: String
    var domains: [String]
    /// Address rules: "203.0.113.0/24", "2001:db8::/32" or one address.
    var cidrs: [String]?
    var selection: Selection
    var enabled: Bool
}

/// A local SOCKS5 or HTTP proxy that follows SmartVPN's rules (macOS).
struct ProxyServer: Codable, Equatable, Identifiable {
    var id: String
    var type: String = "socks5"
    var listen: String?
    var username: String?
    var password: String?
    /// A domain set ID, "default", or nil to follow the rules.
    var via: String?
    var enabled: Bool = true
}

struct ProxyStatus: Codable, Equatable, Identifiable {
    var id: String
    var listen: String
    var connections: Int?
    var error: String?
}

struct Settings: Codable, Equatable {
    var proto: String = "wireguard"
    var transport: Transport = .udp
    var port: Int?
    var defaultSelection: Selection = Selection(mode: .fastest, country: "CH")
    var domainSets: [DomainSet]?
    var allowIPv6: Bool?
    var netShieldLevel: Int?
    /// Proton's VPN Accelerator; nil means on.
    var vpnAccelerator: Bool?
    var portForwarding: Bool?
    var proxies: [ProxyServer]?

    enum CodingKeys: String, CodingKey {
        case proto = "protocol"
        case transport, port
        case defaultSelection = "default"
        case domainSets, allowIPv6, netShieldLevel, vpnAccelerator, portForwarding, proxies
    }
}

struct ProbeLine: Codable, Identifiable, Equatable {
    var server: String
    var ok: Bool
    var status: Int?
    var latencyMs: Double?
    var error: String?
    var id: String { server }
}

/// One server's speed test, run on request through the probe key.
struct SpeedResult: Codable, Equatable {
    var server: String
    var latencyMs: Double?
    var downBps: Double?
    var upBps: Double?
    var error: String?
}

struct PathStatus: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var mode: SelectionMode?
    var server: String?
    var country: String?
    var endpoint: String?
    var rxBytes: UInt64?
    var txBytes: UInt64?
    var handshake: String?
    var pinnedAddresses: Int?
    var lastProbe: String?
    var nextProbe: String?
    var probe: [ProbeLine]?
    var error: String?
}

struct EngineStatus: Codable, Equatable {
    var signedIn: Bool = false
    var username: String?
    var plan: String?
    var connected: Bool = false
    var since: String?
    var transport: String?
    var `protocol`: String?
    var paths: [PathStatus]?
    var appVersion: String?
    var defaultAppVersion: String?
    var forwardedPort: Int?
    var portForwardError: String?
    var proxies: [ProxyStatus]?
}

struct ServerInfo: Codable, Identifiable, Equatable {
    var name: String
    var country: String
    var city: String?
    var tier: Int
    var load: Int
    var score: Double
    var online: Bool
    var secureCore: Bool?
    var features: Int
    var inPlan: Bool
    var transports: [String]?
    var id: String { name }
}

struct HumanVerification: Codable, Equatable {
    var url: String
    var token: String
    var methods: [String]?
}

struct DaemonInfo: Codable, Equatable {
    var version: String?
    var interface: String?
    var physical: String?
    var lastError: String?
}

struct EngineRequest: Encodable {
    var cmd: String
    var username: String?
    var password: String?
    var hvToken: String?
    var hvType: String?
    var code: String?
    var refresh: Bool?
    var settings: Settings?
    var selection: Selection?
    /// Replaces the app identity Proton gets (x-pm-appversion); "" resets it.
    var appVersion: String?
    /// importConfig: the configuration as text.
    var config: String?
    /// ping: logical server names.
    var names: [String]?
    /// speedtest: one logical server name.
    var server: String?
    /// logs: only lines numbered from this on.
    var since: UInt64?
}

struct EngineResponse: Decodable {
    var error: String?
    var config: String?
    var reconnectNeeded: Bool?
    var needs2FA: Bool?
    var humanVerification: HumanVerification?
    var status: EngineStatus?
    var settings: Settings?
    var servers: [ServerInfo]?
    var probe: [ProbeLine]?
    var pings: [String: Double]?
    var speed: SpeedResult?
    var logs: [String]?
    /// The number the next log line will get (logs).
    var logNext: UInt64?
    var daemon: DaemonInfo?
}

struct EngineError: LocalizedError {
    var message: String
    var errorDescription: String? { message }
}

enum Dates {
    private static let withFraction: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private static let plain = ISO8601DateFormatter()

    /// Parses Go's time.Time JSON. Go's zero time comes back as nil.
    static func parse(_ s: String?) -> Date? {
        guard let s, !s.hasPrefix("0001-") else { return nil }
        return withFraction.date(from: s) ?? plain.date(from: s)
    }
}

enum Countries {
    /// Proton's country codes are ISO 3166-1 alpha-2 except the United
    /// Kingdom's "UK" (ISO "GB"); "EL" (Greece in EU usage) is mapped too in
    /// case it appears. Flags and names need the ISO code.
    static func iso(_ code: String) -> String {
        switch code.uppercased() {
        case "UK": return "GB"
        case "EL": return "GR"
        default: return code.uppercased()
        }
    }

    static func name(_ code: String) -> String {
        Locale.current.localizedString(forRegionCode: iso(code)) ?? code
    }

    static func flag(_ code: String) -> String {
        let base: UInt32 = 127397
        var s = ""
        for v in iso(code).unicodeScalars {
            if let u = UnicodeScalar(base + v.value) { s.unicodeScalars.append(u) }
        }
        return s
    }
}
