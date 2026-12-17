import Foundation
import ProbeCore

/// Swift entry points to the shared Go probe engine.
public enum ProbeKit {
    /// The core library version.
    public static var version: String {
        let p = ProbeCoreVersion()!
        defer { ProbeCoreFree(p) }
        return String(cString: p)
    }

    /// Probes a sample of the servers that match `spec` through user-space
    /// WireGuard tunnels and ranks them.
    ///
    /// - Parameters:
    ///   - serversJSON: the server list as Proton's API returns it (or a JSON
    ///     array of logical servers).
    ///   - privateKey: base64 WireGuard key registered for probing. Use a
    ///     different key than the live connection: one key is one peer per
    ///     server, so probing the connected server with the connection's key
    ///     would take over the live tunnel.
    public static func run(spec: ProbeSpec, serversJSON: Data, privateKey: String) async throws -> ProbeResult {
        let specJSON = String(decoding: try JSONEncoder().encode(spec), as: UTF8.self)
        let servers = String(decoding: serversJSON, as: UTF8.self)
        let id = nextID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                Thread.detachNewThread {
                    let out = withC(specJSON, servers, privateKey) { a, b, c in ProbeCoreRun(id, a, b, c) }
                    cont.resume(with: Result { try decode(ProbeResult.self, from: out) })
                }
            }
        } onCancel: {
            ProbeCoreCancel(id)
        }
    }

    /// The servers `spec`'s filter keeps and how many a run would probe.
    public static func sampleSize(spec: ProbeSpec, serversJSON: Data) throws -> (matching: Int, sample: Int) {
        struct Match: Decodable {
            struct Server: Decodable { var Name: String }
            var servers: [Server]?
            var sample: Int
        }
        let specJSON = String(decoding: try JSONEncoder().encode(spec), as: UTF8.self)
        let servers = String(decoding: serversJSON, as: UTF8.self)
        let out = withC(specJSON, servers, "") { a, b, _ in ProbeCoreMatch(a, b) }
        let m = try decode(Match.self, from: out)
        return (m.servers?.count ?? 0, m.sample)
    }

    /// The domain set a host belongs to in a domain-set config (JSON as the
    /// command-line tool reads it), or nil when no set takes it.
    public static func route(configJSON: Data, host: String) throws -> String? {
        let cfg = String(decoding: configJSON, as: UTF8.self)
        let out = withC(cfg, host, "") { a, b, _ in ProbeCoreRoute(a, b) }
        let name = try decode(String.self, from: out)
        return name.isEmpty ? nil : name
    }

    // MARK: - Plumbing

    private static let counter = Counter()

    private static func nextID() -> Int64 { counter.next() }

    /// Calls into the core with three C strings (the core copies them) and
    /// returns its JSON answer as Swift data, freeing the C copy.
    private static func withC(
        _ a: String, _ b: String, _ c: String,
        _ f: (UnsafeMutablePointer<CChar>, UnsafeMutablePointer<CChar>, UnsafeMutablePointer<CChar>) -> UnsafeMutablePointer<CChar>?
    ) -> Data {
        a.withCString { pa in
            b.withCString { pb in
                c.withCString { pc in
                    guard let out = f(UnsafeMutablePointer(mutating: pa), UnsafeMutablePointer(mutating: pb), UnsafeMutablePointer(mutating: pc)) else {
                        return Data()
                    }
                    defer { ProbeCoreFree(out) }
                    return Data(bytes: out, count: strlen(out))
                }
            }
        }
    }

    private struct Answer<T: Decodable>: Decodable {
        var result: T?
        var error: String?
    }

    private static func decode<T: Decodable>(_: T.Type, from data: Data) throws -> T {
        let a = try JSONDecoder().decode(Answer<T>.self, from: data)
        if let e = a.error { throw ProbeError(message: e) }
        guard let r = a.result else { throw ProbeError(message: "empty answer from the probe core") }
        return r
    }
}

private final class Counter: @unchecked Sendable {
    private var value: Int64 = 0
    private let lock = NSLock()
    func next() -> Int64 {
        lock.lock(); defer { lock.unlock() }
        value += 1
        return value
    }
}
