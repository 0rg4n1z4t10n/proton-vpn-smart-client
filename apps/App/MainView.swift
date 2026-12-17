import SwiftUI

struct MainView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            Group {
                if model.status.signedIn {
                    SignedInView()
                } else {
                    SignInView()
                }
            }
            .navigationTitle("SmartVPN")
        }
        .onAppear { model.startPolling() }
    }
}

struct SignedInView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            Section { ConnectionHeader() }
            if let paths = model.status.paths, !paths.isEmpty {
                Section("Routes") {
                    ForEach(paths) { PathRow(path: $0) }
                }
            }
            Section("Connection") {
                NavigationLink("Protocol, transport and server") { ConnectionSettingsView() }
                NavigationLink("Domain sets") { DomainSetsView() }
                NavigationLink("Log") { LogView() }
            }
            Section("Account") {
                LabeledContent("Signed in as", value: model.status.username ?? "")
                LabeledContent("Plan", value: model.status.plan ?? "")
                LabeledContent("Engine", value: model.client.kindLabel)
                Button("Sign out", role: .destructive) { Task { await model.signOut() } }
            }
        }
        .formStyle(.grouped)
    }
}

struct ConnectionHeader: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: model.status.connected ? "lock.shield.fill" : "shield.slash")
                    .foregroundStyle(model.status.connected ? .green : .secondary)
                    .font(.title2)
                VStack(alignment: .leading) {
                    Text(model.status.connected ? "Connected" : "Not connected").font(.headline)
                    if let p = model.status.paths?.first, let server = p.server {
                        Text("\(Countries.flag(p.country ?? "")) \(server) over \(model.status.transport?.uppercased() ?? "")")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
            }
            if model.status.signedIn {
                Button(model.status.connected ? "Disconnect" : "Connect") {
                    Task { model.status.connected ? await model.disconnect() : await model.connect() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.busy)
            }
            if let e = model.errorMessage {
                Text(e).font(.footnote).foregroundStyle(.red)
            }
            if let d = model.daemon?.lastError, !d.isEmpty, model.errorMessage == nil {
                Text(d).font(.footnote).foregroundStyle(.red)
            }
        }
    }
}

struct PathRow: View {
    let path: PathStatus

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(path.name).font(.headline)
                Spacer()
                if let s = path.server {
                    Text("\(Countries.flag(path.country ?? "")) \(s)")
                } else {
                    Text("Connecting…").foregroundStyle(.secondary)
                }
            }
            HStack(spacing: 12) {
                Text(path.mode?.label ?? "")
                Text("↓ \(bytes(path.rxBytes)) ↑ \(bytes(path.txBytes))")
                if let n = path.pinnedAddresses, n > 0, !path.id.isEmpty { Text("\(n) addresses") }
            }
            .font(.caption).foregroundStyle(.secondary)
            if let next = Dates.parse(path.nextProbe) {
                Text("Next probe \(next, style: .relative)").font(.caption).foregroundStyle(.secondary)
            }
            if let e = path.error, !e.isEmpty {
                Text(e).font(.caption).foregroundStyle(.orange)
            }
        }
    }

    private func bytes(_ v: UInt64?) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(v ?? 0), countStyle: .binary)
    }
}

struct LogView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            Text(model.logs.joined(separator: "\n"))
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
        }
        .navigationTitle("Log")
        .toolbar {
            Button("Refresh") { Task { await model.loadLogs() } }
        }
        .task { await model.loadLogs() }
    }
}
