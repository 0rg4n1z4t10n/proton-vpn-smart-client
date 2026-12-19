import SwiftUI

@main
struct SmartVPNTVApp: App {
    @StateObject private var model = AppModel(client: BackedUpClient(TunnelClient()))

    init() {
        // A write to a closed pipe or socket should fail, not end the app.
        // The Go engine exits on SIGPIPE when stderr is a closed pipe, which
        // happened when the Simulator's output relay went away.
        signal(SIGPIPE, SIG_IGN)
    }

    var body: some Scene {
        WindowGroup {
            TVRootView().environmentObject(model)
        }
    }
}

struct TVRootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Group {
            if model.status.signedIn {
                // Tabs along the top: the TV's version of the sidebar.
                TabView {
                    NavigationStack { TVHomeView() }
                        .tabItem { Label("Connect", systemImage: "shield.lefthalf.filled") }
                    NavigationStack { TVDomainSetsView() }
                        .tabItem { Label("Domain Sets", systemImage: "point.3.connected.trianglepath.dotted") }
                    NavigationStack { TVConnectionSettingsView() }
                        .tabItem { Label("Protocol and Servers", systemImage: "slider.horizontal.3") }
                    NavigationStack {
                        List {
                            NavigationLink { TVConfigTextView() } label: { Label("Configuration", systemImage: "doc.text") }
                            NavigationLink { TVLogView() } label: { Label("Log", systemImage: "list.bullet.rectangle") }
                            NavigationLink { TVAccountView() } label: { Label("Account", systemImage: "person.crop.circle") }
                        }
                        .navigationTitle("Settings")
                    }
                    .tabItem { Label("Settings", systemImage: "gearshape") }
                }
            } else {
                NavigationStack {
                    TVSignInView().navigationTitle("SmartVPN")
                }
            }
        }
        .onAppear { model.startPolling() }
    }
}

// MARK: - Shared rows

/// A read-only row that can take focus, so the remote can scroll to it.
struct TVInfoRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack {
            Text(label)
            Spacer()
            Text(value).foregroundStyle(.secondary)
        }
        .focusable()
    }
}

struct TVPathRow: View {
    let path: PathStatus

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(path.name).font(.headline)
                Spacer()
                if let s = path.server {
                    Text("\(Countries.flag(path.country ?? "")) \(s)")
                } else {
                    Text("Connecting…").foregroundStyle(.secondary)
                }
            }
            HStack(spacing: 24) {
                Text(path.mode?.label ?? "")
                Text("↓ \(bytes(path.rxBytes))  ↑ \(bytes(path.txBytes))")
                if let n = path.pinnedAddresses, n > 0, !path.id.isEmpty { Text("\(n) addresses") }
                if let next = Dates.parse(path.nextProbe) {
                    Text("Next probe \(next, style: .relative)")
                }
            }
            .font(.caption).foregroundStyle(.secondary)
            if let e = path.error, !e.isEmpty {
                Text(e).font(.caption).foregroundStyle(.orange)
            }
        }
        .focusable()
    }

    private func bytes(_ v: UInt64?) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(v ?? 0), countStyle: .binary)
    }
}

struct TVLogView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        List {
            ForEach(model.logs.reversed()) { line in
                Text(line.text)
                    .font(.system(.caption, design: .monospaced))
                    .focusable()
            }
        }
        .navigationTitle("Log (Newest First)")
        .task {
            while !Task.isCancelled {
                await model.loadLogs()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }
}

// MARK: - Sign in

struct TVSignInView: View {
    @EnvironmentObject var model: AppModel
    @State private var username = ""
    @State private var password = ""
    @State private var code = ""
    @State private var appVersion = ""

    var body: some View {
        Form {
            if model.needs2FA {
                Section("Two-Factor Code") {
                    TextField("6-digit code", text: $code)
                        .textContentType(.oneTimeCode)
                        .keyboardType(.numberPad)
                    Button("Verify") {
                        Task { await model.submit2FA(code: code); code = "" }
                    }
                    .disabled(code.count < 6 || model.busy)
                }
            } else {
                Section {
                    TextField("Proton username or email", text: $username)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Password", text: $password)
                        .textContentType(.password)
                    Button("Sign In") {
                        Task { await model.signIn(username: username, password: password, appVersion: appVersion) }
                    }
                    .disabled(username.isEmpty || password.isEmpty || model.busy)
                } footer: {
                    Text("Your password goes straight to Proton's sign-in check and is never saved.")
                }
                Section {
                    AppIdentityPicker(value: $appVersion, defaultValue: model.status.defaultAppVersion)
                } header: {
                    Text("Advanced")
                } footer: {
                    Text("Proton checks which app is signing in. SmartVPN sends the identity of Proton's own app for this device. Pick another Proton app, or Custom to type one, if Proton refuses the sign-in or says the version is too old. The choice is kept for later requests.")
                }
            }
            if model.humanVerification != nil {
                Section {
                    Text("Proton wants a human check that Apple TV can't show. Sign in to Proton on another device on this network, wait a few minutes, then try again here.")
                    Button("Try Again") {
                        model.humanVerification = nil
                        Task { await model.signIn(username: username, password: password, appVersion: appVersion) }
                    }
                }
            }
            if model.busy { ProgressView() }
            if let e = model.errorMessage {
                Text(e).foregroundStyle(.red)
            }
        }
        .onChange(of: model.status.signedIn) { _, signedIn in
            if signedIn { password = "" }
        }
        .onAppear {
            if let v = model.status.appVersion, v != model.status.defaultAppVersion { appVersion = v }
        }
    }
}
