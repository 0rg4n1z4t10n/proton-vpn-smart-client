import SwiftUI

struct MainView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Group {
            if model.status.signedIn {
                AppShell()
            } else {
                NavigationStack {
                    SignInView().navigationTitle("SmartVPN")
                }
            }
        }
        .onAppear { model.startPolling() }
    }
}

/// The places the app has, in sidebar order.
enum AppSection: String, CaseIterable, Identifiable, Hashable {
    case connect, domainSets, proxies, connection, configuration, log, account

    var id: String { rawValue }

    var title: String {
        switch self {
        case .connect: return "Connect"
        case .domainSets: return "Domain Sets"
        case .proxies: return "Proxies"
        case .connection: return "Protocol and Servers"
        case .configuration: return "Configuration"
        case .log: return "Log"
        case .account: return "Account"
        }
    }

    var symbol: String {
        switch self {
        case .connect: return "shield.lefthalf.filled"
        case .domainSets: return "point.3.connected.trianglepath.dotted"
        case .proxies: return "arrow.triangle.branch"
        case .connection: return "slider.horizontal.3"
        case .configuration: return "doc.text"
        case .log: return "list.bullet.rectangle"
        case .account: return "person.crop.circle"
        }
    }

    /// Rules: where traffic goes. Proxies exist on macOS only.
    static var rules: [AppSection] {
        #if os(macOS)
        return [.domainSets, .proxies]
        #else
        return [.domainSets]
        #endif
    }

    static let settings: [AppSection] = [.connection, .configuration, .log, .account]

    @ViewBuilder var destination: some View {
        switch self {
        case .connect: HomeView()
        case .domainSets: DomainSetsView()
        case .proxies:
            #if os(macOS)
            ProxiesView()
            #else
            EmptyView()
            #endif
        case .connection: ConnectionSettingsView()
        case .configuration: ConfigTextView()
        case .log: LogView()
        case .account: AccountView()
        }
    }
}

/// Signed in: a sidebar on the Mac and on iPad, tabs on iPhone.
struct AppShell: View {
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    var body: some View {
        #if os(iOS)
        if sizeClass == .compact {
            CompactShell()
        } else {
            SidebarShell()
        }
        #else
        SidebarShell()
        #endif
    }
}

struct SidebarShell: View {
    @EnvironmentObject var model: AppModel
    @State private var selection: AppSection? = .connect

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                NavigationLink(value: AppSection.connect) {
                    HStack {
                        Label(AppSection.connect.title, systemImage: AppSection.connect.symbol)
                        Spacer()
                        Circle()
                            .fill(model.status.connected ? Color.green : Color.secondary.opacity(0.4))
                            .frame(width: 8, height: 8)
                    }
                }
                Section("Rules") {
                    ForEach(AppSection.rules) { s in
                        NavigationLink(value: s) { Label(s.title, systemImage: s.symbol) }
                    }
                }
                Section("Settings") {
                    ForEach(AppSection.settings) { s in
                        NavigationLink(value: s) { Label(s.title, systemImage: s.symbol) }
                    }
                }
            }
            .navigationTitle("SmartVPN")
            #if os(macOS)
            .navigationSplitViewColumnWidth(min: 190, ideal: 210)
            #endif
        } detail: {
            NavigationStack {
                (selection ?? .connect).destination
            }
            .id(selection)
        }
    }
}

/// iPhone: Connect, Domain Sets and Settings as tabs.
struct CompactShell: View {
    var body: some View {
        TabView {
            NavigationStack { HomeView() }
                .tabItem { Label("Connect", systemImage: AppSection.connect.symbol) }
            NavigationStack { DomainSetsView() }
                .tabItem { Label("Domain Sets", systemImage: AppSection.domainSets.symbol) }
            NavigationStack {
                List {
                    ForEach(AppSection.settings) { s in
                        NavigationLink { s.destination } label: { Label(s.title, systemImage: s.symbol) }
                    }
                }
                .navigationTitle("Settings")
            }
            .tabItem { Label("Settings", systemImage: "gearshape") }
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
    @State private var follow = true

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                // One lazily built row per line: only the rows on screen are
                // laid out, and new lines are appended rather than the whole
                // log being rebuilt.
                LazyVStack(alignment: .leading, spacing: 1) {
                    ForEach(model.logs) { line in
                        Text(line.text)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .id(line.id)
                    }
                }
                .padding()
            }
            .onChange(of: model.logs.last?.id) { last in
                if follow, let last { proxy.scrollTo(last, anchor: .bottom) }
            }
            .onAppear {
                if let last = model.logs.last?.id { proxy.scrollTo(last, anchor: .bottom) }
            }
        }
        .navigationTitle("Log")
        .toolbar {
            Toggle(isOn: $follow) { Label("Follow New Lines", systemImage: "arrow.down.to.line") }
            ShareLink(item: model.logs.map(\.text).joined(separator: "\n")) {
                Label("Share Log", systemImage: "square.and.arrow.up")
            }
        }
        .task {
            // New lines show up within a second while the log is open.
            while !Task.isCancelled {
                await model.loadLogs()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }
}
