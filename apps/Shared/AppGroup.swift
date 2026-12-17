import Foundation

enum AppGroup {
    /// The app group shared by the app and its tunnel extension, from the
    /// SmartVPNAppGroup Info.plist key (it differs between macOS and iOS).
    static var identifier: String? {
        Bundle.main.object(forInfoDictionaryKey: "SmartVPNAppGroup") as? String
    }

    /// Where the engine keeps its state. Falls back to Application Support
    /// when the build has no app group (unsigned test builds).
    static var stateDirectory: URL {
        if let id = identifier,
           let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) {
            return url.appendingPathComponent("engine", isDirectory: true)
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("SmartVPN", isDirectory: true)
    }
}
