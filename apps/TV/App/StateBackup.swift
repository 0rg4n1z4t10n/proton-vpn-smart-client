import Foundation
import Security

/// Apple TV may delete an app's files, its app group folder included, when
/// storage runs low; the Keychain is kept. The engine's state (Proton
/// session, WireGuard key seeds, certificates, settings) is mirrored there,
/// so a purge doesn't mean signing in again and registering new keys with
/// Proton, which it rate limits.
enum StateBackup {
    private static let service = "dev.smartvpn.engine-state"
    private static let account = "state.json"
    private static let lock = NSLock()
    private static var lastSaved: Data?

    private static var stateFile: URL {
        AppGroup.stateDirectory.appendingPathComponent("state.json")
    }

    private static var baseQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    /// Puts the saved state back when the file is gone. Returns true when it
    /// restored something.
    @discardableResult
    static func restoreIfNeeded() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let file = stateFile
        guard !FileManager.default.fileExists(atPath: file.path) else { return false }
        var q = baseQuery
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data, !data.isEmpty else {
            return false
        }
        do {
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: file, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            lastSaved = data
            return true
        } catch {
            return false
        }
    }

    /// Copies the state file to the Keychain when it changed.
    static func backup() {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: stateFile), !data.isEmpty, data != lastSaved else { return }
        let attrs: [String: Any] = [kSecValueData as String: data,
                                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        var status = SecItemUpdate(baseQuery as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            var add = baseQuery
            add.merge(attrs) { _, new in new }
            status = SecItemAdd(add as CFDictionary, nil)
        }
        if status == errSecSuccess { lastSaved = data }
    }
}

/// Wraps the tunnel client so every command first restores a purged state
/// and afterwards backs up what changed.
final class BackedUpClient: EngineClient {
    private let inner: EngineClient
    var kindLabel: String { inner.kindLabel }

    init(_ inner: EngineClient) {
        self.inner = inner
    }

    func send(_ req: EngineRequest) async throws -> EngineResponse {
        StateBackup.restoreIfNeeded()
        defer { StateBackup.backup() }
        return try await inner.send(req)
    }

    func connect() async throws {
        StateBackup.restoreIfNeeded()
        defer { StateBackup.backup() }
        try await inner.connect()
    }

    func disconnect() async throws {
        defer { StateBackup.backup() }
        try await inner.disconnect()
    }
}
