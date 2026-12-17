import Foundation

/// A probe: which servers to consider, the HTTP request sent through each
/// sampled server, how to judge the answer and how to rank servers. Field
/// names match the Go `probe.Spec` JSON. Durations are strings like "10s".
public struct ProbeSpec: Codable, Equatable, Sendable {
    public struct Filter: Codable, Equatable, Sendable {
        public var countries: [String]?
        public var cities: [String]?
        /// Logical server names like "CH#12"; when set, only these.
        public var servers: [String]?
        /// Highest server tier the plan allows (0 free, 2 paid).
        public var maxTier: Int?
        /// Features: secure-core, tor, p2p, streaming, ipv6.
        public var require: [String]?
        public var exclude: [String]?
        public var maxLoad: Int?
        /// Only servers that take this protocol: wireguard-udp, wireguard-tcp,
        /// wireguard-tls, openvpn-udp, openvpn-tcp or ikev2. The probe still
        /// runs over WireGuard to the same machine; results carry its entry
        /// for this protocol in `connect`.
        public var `protocol`: String?

        public init(countries: [String]? = nil, cities: [String]? = nil, servers: [String]? = nil,
                    maxTier: Int? = nil, require: [String]? = nil, exclude: [String]? = nil, maxLoad: Int? = nil,
                    protocol: String? = nil) {
            self.countries = countries; self.cities = cities; self.servers = servers
            self.maxTier = maxTier; self.require = require; self.exclude = exclude; self.maxLoad = maxLoad
            self.protocol = `protocol`
        }

        enum CodingKeys: String, CodingKey {
            case countries, cities, servers, require, exclude, `protocol`
            case maxTier = "max_tier", maxLoad = "max_load"
        }
    }

    public struct Request: Codable, Equatable, Sendable {
        public var url: String
        public var method: String?
        public var headers: [String: [String]]?
        public var body: String?
        public var timeout: String?
        public var insecure: Bool?
        public var followRedirects: Bool?

        public init(url: String, method: String? = nil, headers: [String: [String]]? = nil, body: String? = nil,
                    timeout: String? = nil, insecure: Bool? = nil, followRedirects: Bool? = nil) {
            self.url = url; self.method = method; self.headers = headers; self.body = body
            self.timeout = timeout; self.insecure = insecure; self.followRedirects = followRedirects
        }

        enum CodingKeys: String, CodingKey {
            case url, method, headers, body, timeout, insecure
            case followRedirects = "follow_redirects"
        }
    }

    public struct Check: Codable, Equatable, Sendable {
        /// Accepted statuses: "200", "2xx", "200-299". Default 2xx and 3xx.
        public var status: [String]?
        /// Header name to a regular expression its value must match.
        public var headers: [String: String]?
        public var body: String?
        public var bodyNot: String?
        /// JSON path (like "data.items.0.id") to a regular expression.
        public var json: [String: String]?
        public var maxLatency: String?

        public init(status: [String]? = nil, headers: [String: String]? = nil, body: String? = nil,
                    bodyNot: String? = nil, json: [String: String]? = nil, maxLatency: String? = nil) {
            self.status = status; self.headers = headers; self.body = body
            self.bodyNot = bodyNot; self.json = json; self.maxLatency = maxLatency
        }

        enum CodingKeys: String, CodingKey {
            case status, headers, body, json
            case bodyNot = "body_not", maxLatency = "max_latency"
        }
    }

    public struct Rank: Codable, Equatable, Sendable {
        /// ttfb (default), total, connect, handshake, load, score, size,
        /// status, header:NAME, json:PATH, body:REGEX.
        public var by: String?
        /// "asc" (lower is better, default) or "desc".
        public var order: String?
        /// median (default), mean, min, max, p90.
        public var aggregate: String?

        public init(by: String? = nil, order: String? = nil, aggregate: String? = nil) {
            self.by = by; self.order = order; self.aggregate = aggregate
        }
    }

    public struct Sample: Codable, Equatable, Sendable {
        /// Share of matching servers to probe, 0-100 (default 50).
        public var percent: Double?
        public var count: Int?
        /// random (default), score or load.
        public var strategy: String?
        public var seed: Int64?

        public init(percent: Double? = nil, count: Int? = nil, strategy: String? = nil, seed: Int64? = nil) {
            self.percent = percent; self.count = count; self.strategy = strategy; self.seed = seed
        }
    }

    public var name: String?
    public var filter: Filter
    public var request: Request
    public var check: Check?
    public var rank: Rank?
    public var sample: Sample?
    /// udp (default), tcp or tls (Stealth).
    public var transport: String?
    public var port: Int?
    public var attempts: Int?
    public var concurrency: Int?
    public var handshakeTimeout: String?

    public init(name: String? = nil, filter: Filter, request: Request, check: Check? = nil, rank: Rank? = nil,
                sample: Sample? = nil, transport: String? = nil, port: Int? = nil, attempts: Int? = nil,
                concurrency: Int? = nil, handshakeTimeout: String? = nil) {
        self.name = name; self.filter = filter; self.request = request; self.check = check; self.rank = rank
        self.sample = sample; self.transport = transport; self.port = port; self.attempts = attempts
        self.concurrency = concurrency; self.handshakeTimeout = handshakeTimeout
    }

    enum CodingKeys: String, CodingKey {
        case name, filter, request, check, rank, sample, transport, port, attempts, concurrency
        case handshakeTimeout = "handshake_timeout"
    }
}

/// One server's outcome. Time values (ranking values for ttfb, total,
/// connect, handshake) are in milliseconds; `handshake` is in nanoseconds
/// as Go encodes durations.
public struct ServerResult: Codable, Equatable, Sendable {
    public var rank: Int
    public var name: String
    public var country: String
    public var city: String?
    public var entryIP: String
    public var load: Int
    public var passed: Int
    public var passRate: Double
    public var value: Double?
    public var ok: Bool
    public var error: String?
    /// The machine's entry for the filter's protocol, when one was set.
    public var connect: Entry?

    /// Where to connect to a machine over a protocol. Empty ports mean the
    /// protocol's default ports.
    public struct Entry: Codable, Equatable, Sendable {
        public var `protocol`: String
        public var ip: String
        public var ports: [Int]?
    }

    enum CodingKeys: String, CodingKey {
        case rank, name, country, city, load, passed, value, ok, error
        case entryIP = "entry_ip", passRate = "pass_rate", connect = "connect_entry"
    }
}

/// The ranked outcome of a probe run.
public struct ProbeResult: Codable, Equatable, Sendable {
    public var name: String?
    public var metric: String
    public var order: String
    /// Servers that matched the filter, and how many were probed.
    public var matching: Int
    public var sampled: Int
    public var servers: [ServerResult]
    public var best: ServerResult?
}

public struct ProbeError: Error, CustomStringConvertible, Equatable, Sendable {
    public var message: String
    public var description: String { message }
}
