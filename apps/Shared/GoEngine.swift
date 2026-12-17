import Foundation
import SmartVPNCore

/// Calls into the Go engine linked into this process.
enum GoEngine {
    private static let lock = NSLock()
    private static var started = false

    static func start(inExtension: Bool) throws {
        lock.lock()
        defer { lock.unlock() }
        if started { return }
        let dir = AppGroup.stateDirectory
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let err = dir.path.withCString({ SmartVPNInit(UnsafeMutablePointer(mutating: $0), inExtension ? 1 : 0) }) {
            defer { SmartVPNFree(err) }
            throw EngineError(message: String(cString: err))
        }
        started = true
    }

    /// Runs one JSON command. Blocking: call off the main thread.
    static func handle(_ json: Data) -> Data {
        let reply: UnsafeMutablePointer<CChar>? = json.withUnsafeBytes { raw -> UnsafeMutablePointer<CChar>? in
            var bytes = [CChar](repeating: 0, count: raw.count + 1)
            for (i, b) in raw.enumerated() { bytes[i] = CChar(bitPattern: b) }
            return bytes.withUnsafeMutableBufferPointer { SmartVPNHandle($0.baseAddress) }
        }
        guard let reply else { return Data("{\"error\":\"no reply\"}".utf8) }
        defer { SmartVPNFree(reply) }
        return Data(String(cString: reply).utf8)
    }

    static func prepare() throws {
        if let err = SmartVPNPrepare() {
            defer { SmartVPNFree(err) }
            throw EngineError(message: String(cString: err))
        }
    }

    static func connect(mtu: Int) throws {
        if let err = SmartVPNConnect(-1, Int32(mtu)) {
            defer { SmartVPNFree(err) }
            throw EngineError(message: String(cString: err))
        }
    }

    static func disconnect() { SmartVPNDisconnect() }

    static var tunnelMTU: Int { Int(SmartVPNTunnelMTU()) }

    static func plan() -> NetworkPlan {
        guard let p = SmartVPNPlan() else { return NetworkPlan() }
        defer { SmartVPNFree(p) }
        return (try? JSONDecoder().decode(NetworkPlan.self, from: Data(String(cString: p).utf8))) ?? NetworkPlan()
    }

    /// Registers the function the engine calls to add and remove routes for
    /// single addresses. It gets {"add":[...],"remove":[...]} and returns 0
    /// once the routes are in place.
    static func setRoutesCallback(_ f: @escaping @convention(c) (UnsafePointer<CChar>?) -> Int32) {
        SmartVPNSetRoutesCallback(f)
    }

    static func settings() -> Settings? {
        guard let p = SmartVPNSettings() else { return nil }
        defer { SmartVPNFree(p) }
        return try? JSONDecoder().decode(Settings.self, from: Data(String(cString: p).utf8))
    }
}
