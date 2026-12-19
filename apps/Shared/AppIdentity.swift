import SwiftUI

// The app identities SmartVPN can send to Proton in x-pm-appversion. Each
// value copies the format Proton's own client builds for that platform,
// with that client's latest public release. docs/app-identity.md says
// where every value comes from and how to update the list.

struct AppIdentity: Identifiable, Hashable {
    let label: String
    let value: String
    var id: String { value }
}

enum AppIdentities {
    static let known: [AppIdentity] = [
        AppIdentity(label: "Proton VPN for macOS 6.5.2", value: "macos-vpn@6.5.2"),
        AppIdentity(label: "Proton VPN for iPhone and iPad 8.0.0", value: "ios-vpn@8.0.0"),
        AppIdentity(label: "Proton VPN for Apple TV 1.6.1", value: "appletv-vpn@1.6.1"),
        AppIdentity(label: "Proton VPN for Windows 5.1.10 (x64)", value: "windows-vpn@5.1.10+X64"),
        AppIdentity(label: "Proton VPN for Windows 5.1.10 (Arm)", value: "windows-vpn@5.1.10+Arm64"),
        AppIdentity(label: "Proton VPN for Android 5.22.38 (Google Play)", value: "android-vpn@5.22.38.0+play"),
        AppIdentity(label: "Proton VPN for Android TV 5.22.38 (Google Play)", value: "android_tv-vpn@5.22.38.0+play"),
        AppIdentity(label: "Proton VPN for Linux 7.0.0 (desktop app)", value: "linux-vpn-gui@7.0.0"),
        AppIdentity(label: "Proton VPN for Linux 7.0.0 (command line)", value: "linux-vpn-cli@7.0.0"),
    ]

    static func label(for value: String) -> String? {
        known.first { $0.value == value }?.label
    }
}

/// A menu of the known identities, the device's default first and a
/// Custom choice last that shows a text field. `value` is "" for the
/// default, which is what the engine expects.
struct AppIdentityPicker: View {
    @Binding var value: String
    let defaultValue: String?
    @State private var custom = false

    private static let customTag = "\u{1}custom"

    private var isDefault: Bool { value.isEmpty || value == defaultValue }
    private var isKnown: Bool { AppIdentities.label(for: value) != nil }

    private var choice: Binding<String> {
        Binding(
            get: {
                if custom { return Self.customTag }
                if isDefault { return "" }
                return isKnown ? value : Self.customTag
            },
            set: { new in
                if new == Self.customTag {
                    custom = true
                    if isDefault, let d = defaultValue { value = d }
                } else {
                    custom = false
                    value = new
                }
            }
        )
    }

    private var defaultLabel: String {
        guard let d = defaultValue else { return "Default" }
        return "Default: " + (AppIdentities.label(for: d) ?? d)
    }

    var body: some View {
        Picker("App identity sent to Proton", selection: choice) {
            Text(defaultLabel).tag("")
            ForEach(AppIdentities.known.filter { $0.value != defaultValue }) { id in
                Text(id.label).tag(id.value)
            }
            Text("Custom…").tag(Self.customTag)
        }
        if choice.wrappedValue == Self.customTag {
            TextField("Custom identity", text: $value, prompt: Text("name@version"))
                #if os(iOS) || os(tvOS)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                #endif
        }
    }
}
