import Foundation

// These types mirror the engine's JSON (engine/settings.go, status.go,
// commands.go). Optional fields match Go's omitempty.

enum SelectionMode: String, Codable, CaseIterable, Identifiable {
    case fastest, probe, manual, direct
    var id: String { rawValue }
    var label: String {
        switch self {
        case .fastest: return "Fastest by Proton score"
        case .probe: return "Best by probe"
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
    var selection: Selection
    var enabled: Bool
}

struct Settings: Codable, Equatable {
    var proto: String = "wireguard"
    var transport: Transport = .udp
    var port: Int?
    var defaultSelection: Selection = Selection(mode: .fastest, country: "CH")
    var domainSets: [DomainSet]?
    var allowIPv6: Bool?
    var netShieldLevel: Int?

    enum CodingKeys: String, CodingKey {
        case proto = "protocol"
        case transport, port
        case defaultSelection = "default"
        case domainSets, allowIPv6, netShieldLevel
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
}

struct EngineResponse: Decodable {
    var error: String?
    var reconnectNeeded: Bool?
    var needs2FA: Bool?
    var humanVerification: HumanVerification?
    var status: EngineStatus?
    var settings: Settings?
    var servers: [ServerInfo]?
    var probe: [ProbeLine]?
    var logs: [String]?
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
    static func name(_ code: String) -> String {
        Locale.current.localizedString(forRegionCode: code) ?? code
    }

    static func flag(_ code: String) -> String {
        let base: UInt32 = 127397
        var s = ""
        for v in code.uppercased().unicodeScalars {
            if let u = UnicodeScalar(base + v.value) { s.unicodeScalars.append(u) }
        }
        return s
    }
}
