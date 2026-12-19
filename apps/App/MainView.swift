import SwiftUI

struct MainView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            Group {
                if model.status.signedIn {
                    HomeView()
                } else {
                    SignInView()
                }
            }
            .navigationTitle("SmartVPN")
        }
        .onAppear { model.startPolling() }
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
