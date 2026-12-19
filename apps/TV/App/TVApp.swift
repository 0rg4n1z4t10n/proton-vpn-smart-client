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
        NavigationStack {
            Group {
                if model.status.signedIn {
                    TVHomeView()
                } else {
                    TVSignInView()
                }
            }
            .navigationTitle("SmartVPN")
        }
        .onAppear { model.startPolling() }
    }
}

// MARK: - Home

struct TVHomeView: View {
    @EnvironmentObject var model: AppModel
    @State private var confirmSignOut = false

    var body: some View {
        List {
            Section {
                TVConnectionHeader()
            }
            if let paths = model.status.paths, !paths.isEmpty {
                Section("Routes") {
                    ForEach(paths) { TVPathRow(path: $0) }
                }
            }
            Section("Settings") {
                NavigationLink("Protocol, transport and server") { TVConnectionSettingsView() }
                NavigationLink("Domain sets") { TVDomainSetsView() }
                NavigationLink("Log") { TVLogView() }
            }
            Section("Account") {
                TVInfoRow(label: "Signed in as", value: model.status.username ?? "")
                TVInfoRow(label: "Plan", value: model.status.plan ?? "")
                Button("Sign out", role: .destructive) { confirmSignOut = true }
            }
        }
        .confirmationDialog("Sign out of Proton?", isPresented: $confirmSignOut) {
            Button("Sign out", role: .destructive) { Task { await model.signOut() } }
        }
    }
}

struct TVConnectionHeader: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 24) {
                Image(systemName: model.status.connected ? "lock.shield.fill" : "shield.slash")
                    .font(.system(size: 60))
                    .foregroundStyle(model.status.connected ? .green : .secondary)
                VStack(alignment: .leading, spacing: 6) {
                    Text(model.status.connected ? "Connected" : "Not connected").font(.title2.bold())
                    if let p = model.status.paths?.first, let server = p.server {
                        Text("\(Countries.flag(p.country ?? "")) \(server) over \(model.status.transport?.uppercased() ?? "")")
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if model.busy { ProgressView() }
            }
            Button {
                Task { model.status.connected ? await model.disconnect() : await model.connect() }
            } label: {
                Text(model.status.connected ? "Disconnect" : "Connect").frame(minWidth: 320)
            }
            .disabled(model.busy)
            if let e = model.errorMessage {
                Text(e).font(.callout).foregroundStyle(.red)
            }
        }
        .padding(.vertical, 8)
    }
}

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
            Button("Refresh") { Task { await model.loadLogs() } }
            ForEach(Array(model.logs.enumerated()), id: \.offset) { _, line in
                Text(line)
                    .font(.system(.caption, design: .monospaced))
                    .focusable()
            }
        }
        .navigationTitle("Log")
        .task { await model.loadLogs() }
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
                Section("Two-factor code") {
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
                    Button("Sign in") {
                        Task { await model.signIn(username: username, password: password, appVersion: appVersion) }
                    }
                    .disabled(username.isEmpty || password.isEmpty || model.busy)
                } footer: {
                    Text("Your password goes straight to Proton's sign-in check and is never saved.")
                }
                Section {
                    TextField("App identity sent to Proton", text: $appVersion, prompt: Text(model.status.defaultAppVersion ?? "Other"))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    Text("Advanced")
                } footer: {
                    Text("Proton checks which app is signing in. SmartVPN sends the identity of Proton's own app for this device. Leave this empty to keep it, or type another one if Proton says the version is too old. It is kept for later requests.")
                }
            }
            if model.humanVerification != nil {
                Section {
                    Text("Proton wants a human check that Apple TV can't show. Sign in to Proton on another device on this network, wait a few minutes, then try again here.")
                    Button("Try again") {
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
