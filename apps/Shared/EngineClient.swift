import Foundation
import NetworkExtension

/// How the app reaches the engine. The same JSON commands go to the macOS
/// helper daemon (unsigned test builds) or to the packet tunnel extension.
protocol EngineClient: AnyObject {
    var kindLabel: String { get }
    func send(_ req: EngineRequest) async throws -> EngineResponse
    func connect() async throws
    func disconnect() async throws
}

extension EngineClient {
    func call(_ req: EngineRequest) async throws -> EngineResponse {
        let r = try await send(req)
        if let e = r.error, !e.isEmpty, r.humanVerification == nil {
            throw EngineError(message: e)
        }
        return r
    }
}

private let encoder = JSONEncoder()
private let decoder = JSONDecoder()

// MARK: - Packet tunnel extension

/// Talks to the tunnel extension. While the tunnel is down, commands run in
/// an engine inside the app that shares the extension's saved state.
final class TunnelClient: EngineClient {
    let kindLabel = "Network Extension"
    private var manager: NETunnelProviderManager?

    static var providerBundleID: String {
        (Bundle.main.bundleIdentifier ?? "dev.smartvpn.app") + ".tunnel"
    }

    private func loadManager() async throws -> NETunnelProviderManager {
        if let m = manager { return m }
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        let m = all.first ?? NETunnelProviderManager()
        if all.isEmpty {
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.providerBundleID
            proto.serverAddress = "Proton VPN servers"
            m.protocolConfiguration = proto
            m.localizedDescription = "SmartVPN"
            m.isEnabled = true
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
        }
        manager = m
        return m
    }

    private var session: NETunnelProviderSession? {
        manager?.connection as? NETunnelProviderSession
    }

    private var isUp: Bool {
        guard let s = session else { return false }
        return s.status == .connected || s.status == .reasserting
    }

    func send(_ req: EngineRequest) async throws -> EngineResponse {
        _ = try? await loadManager()
        let data = try encoder.encode(req)
        if isUp, let s = session {
            let reply: Data = try await withCheckedThrowingContinuation { cont in
                do {
                    try s.sendProviderMessage(data) { resp in
                        cont.resume(returning: resp ?? Data())
                    }
                } catch {
                    cont.resume(throwing: error)
                }
            }
            return try decoder.decode(EngineResponse.self, from: reply)
        }
        try GoEngine.start(inExtension: false)
        return try await Task.detached {
            _ = GoEngine.handle(Data("{\"cmd\":\"reload\"}".utf8))
            return try decoder.decode(EngineResponse.self, from: GoEngine.handle(data))
        }.value
    }

    func connect() async throws {
        let m = try await loadManager()
        if !m.isEnabled {
            m.isEnabled = true
            try await m.saveToPreferences()
        }
        try m.connection.startVPNTunnel()
    }

    func disconnect() async throws {
        let m = try await loadManager()
        m.connection.stopVPNTunnel()
    }
}

// MARK: - macOS helper daemon

#if os(macOS)
/// Talks to smartvpnd over its Unix socket.
final class DaemonClient: EngineClient {
    let kindLabel = "Helper daemon"
    static let socketPath = "/var/run/smartvpnd.sock"

    static var isInstalled: Bool { FileManager.default.fileExists(atPath: socketPath) }

    func send(_ req: EngineRequest) async throws -> EngineResponse {
        var data = try encoder.encode(req)
        data.append(0x0a)
        let payload = data
        let reply = try await Task.detached { try Self.roundTrip(payload) }.value
        return try decoder.decode(EngineResponse.self, from: reply)
    }

    func connect() async throws { _ = try await call(EngineRequest(cmd: "connect")) }
    func disconnect() async throws { _ = try await call(EngineRequest(cmd: "disconnect")) }

    private static func roundTrip(_ payload: Data) throws -> Data {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw EngineError(message: "socket: \(errno)") }
        defer { close(fd) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let path = Array(socketPath.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for (i, c) in path.prefix(buf.count - 1).enumerated() { buf[i] = UInt8(bitPattern: c) }
        }
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard ok == 0 else {
            throw EngineError(message: "The SmartVPN helper isn't running. Install it with the SmartVPN package.")
        }
        var tv = timeval(tv_sec: 200, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        try payload.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let n = write(fd, raw.baseAddress!.advanced(by: off), raw.count - off)
                if n <= 0 { throw EngineError(message: "write to helper failed") }
                off += n
            }
        }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            out.append(contentsOf: buf[0..<n])
            if buf[n - 1] == 0x0a { break }
        }
        if out.isEmpty { throw EngineError(message: "no reply from helper") }
        return out
    }
}
#endif

enum EngineClients {
    /// Picks the helper daemon on macOS when it is installed, otherwise the
    /// Network Extension.
    static func make() -> EngineClient {
        #if os(macOS)
        if DaemonClient.isInstalled { return DaemonClient() }
        #endif
        return TunnelClient()
    }
}
