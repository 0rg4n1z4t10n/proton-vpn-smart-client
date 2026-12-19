import SwiftUI

// The signed-in home screen, shared by macOS and iOS: one large control
// that shows and changes the connection, a quick connect, and a searchable
// list of countries. Settings, domain sets, the log and the account sit one
// step away.

struct HomeView: View {
    @EnvironmentObject var model: AppModel
    @State private var search = ""

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                StatusHero(size: 168)
                    .padding(.top, 12)
                RoutesSummary()
                LocationList(search: $search)
                MoreLinks()
            }
            .padding()
            .frame(maxWidth: 640)
            .frame(maxWidth: .infinity)
        }
    }
}

/// The state of the connection as one round control: tap to connect or
/// disconnect. `size` is the diameter of the ring.
struct StatusHero: View {
    @EnvironmentObject var model: AppModel
    var size: CGFloat = 168
    var compact = false

    private var state: HeroState {
        if model.busy { return .working }
        if model.status.connected {
            let ready = model.status.paths?.contains { $0.server != nil } ?? false
            return ready ? .protected : .working
        }
        return .unprotected
    }

    var body: some View {
        VStack(spacing: compact ? 8 : 14) {
            Button {
                Task { model.status.connected ? await model.disconnect() : await model.connect() }
            } label: {
                ZStack {
                    Circle()
                        .fill(state.color.opacity(0.14))
                    Circle()
                        .strokeBorder(state.color, lineWidth: size * 0.05)
                    if state == .working {
                        ProgressView().controlSize(compact ? .small : .large)
                    } else {
                        Image(systemName: state.symbol)
                            .font(.system(size: size * 0.34, weight: .semibold))
                            .foregroundStyle(state.color)
                    }
                }
                .frame(width: size, height: size)
                .contentShape(Circle())
            }
            .buttonStyle(.plain)
            .disabled(model.busy || !model.status.signedIn)
            .accessibilityLabel(model.status.connected ? "Disconnect" : "Connect")

            VStack(spacing: 4) {
                Text(state.title)
                    .font(compact ? .headline : .title2.weight(.semibold))
                Text(subtitle)
                    .font(compact ? .caption : .subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                if model.status.connected, let since = Dates.parse(model.status.since) {
                    HStack(spacing: 12) {
                        Text(since, style: .timer).monospacedDigit()
                        Text("↓ \(Bytes.text(totals.rx))  ↑ \(Bytes.text(totals.tx))").monospacedDigit()
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                if model.status.connected, model.settings.portForwarding == true {
                    Text(model.status.forwardedPort.map { "Forwarded port \($0)" } ?? (model.status.portForwardError ?? "Asking for a forwarded port…"))
                        .font(.caption)
                        .foregroundStyle(model.status.forwardedPort == nil ? Color.orange : Color.secondary)
                        .textSelection(.enabled)
                }
            }

            if !model.status.connected && model.status.signedIn {
                Button {
                    Task { await model.quickConnect() }
                } label: {
                    Label("Quick connect", systemImage: "bolt.fill")
                        .frame(minWidth: compact ? 0 : 180)
                }
                .buttonStyle(.borderedProminent)
                .tint(.teal)
                .controlSize(compact ? .regular : .large)
                .disabled(model.busy)
            }

            if let e = model.errorMessage {
                Text(e).font(.footnote).foregroundStyle(.red).multilineTextAlignment(.center)
            } else if let d = model.daemon?.lastError, !d.isEmpty {
                Text(d).font(.footnote).foregroundStyle(.red).multilineTextAlignment(.center)
            }
        }
    }

    private var subtitle: String {
        let proto = VPNProtocol(rawValue: model.status.`protocol` ?? "")?.label ?? "WireGuard"
        let tr = Transport(rawValue: model.status.transport ?? "")?.label ?? ""
        if model.status.connected, let p = model.status.paths?.first(where: { $0.id.isEmpty }) ?? model.status.paths?.first {
            if let server = p.server {
                return "\(Countries.flag(p.country ?? "")) \(server) · \(proto) \(tr)"
            }
            return "Finding a server…"
        }
        return "Next: \(model.locationLabel(model.settings.defaultSelection)) · \(proto) \(tr)"
    }

    private var totals: (rx: UInt64, tx: UInt64) {
        (model.status.paths ?? []).reduce((0, 0)) { ($0.0 + ($1.rxBytes ?? 0), $0.1 + ($1.txBytes ?? 0)) }
    }
}

enum HeroState {
    case protected, unprotected, working
    var color: Color {
        switch self {
        case .protected: return .green
        case .unprotected: return .orange
        case .working: return .secondary
        }
    }
    var symbol: String {
        switch self {
        case .protected: return "lock.shield.fill"
        case .unprotected: return "power"
        case .working: return "hourglass"
        }
    }
    var title: String {
        switch self {
        case .protected: return "Protected"
        case .unprotected: return "Not protected"
        case .working: return "Connecting…"
        }
    }
}

/// Where each domain set goes, shown only when there are domain sets.
struct RoutesSummary: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let sets = (model.status.paths ?? []).filter { !$0.id.isEmpty }
        if model.status.connected && !sets.isEmpty {
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Domain sets").font(.headline)
                    ForEach(sets) { PathRow(path: $0) }
                }
            }
        }
    }
}

/// Countries to connect to, the ones in the plan first. Tapping a country
/// opens it in place: the fastest server there, the best by probe, then its
/// servers with load, ping, the last probe and live speed.
struct LocationList: View {
    @EnvironmentObject var model: AppModel
    @Binding var search: String
    @State private var expanded: String?

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Text("Locations").font(.headline)
                    Spacer()
                    Button {
                        Task { await model.loadServers(refresh: true) }
                    } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(.borderless)
                    .help("Refresh the server list")
                }
                .padding(.bottom, 8)
                TextField("Search countries", text: $search)
                    .textFieldStyle(.roundedBorder)
                    .padding(.bottom, 8)
                if model.servers.isEmpty {
                    Text("Loading servers…").foregroundStyle(.secondary).padding(.vertical, 8)
                }
                LocationRow(code: nil, count: model.servers.filter { $0.inPlan && $0.online }.count, locked: false)
                ForEach(filtered, id: \.code) { c in
                    Divider()
                    Button {
                        withAnimation(.easeInOut(duration: 0.2)) {
                            expanded = expanded == c.code ? nil : c.code
                        }
                    } label: {
                        LocationLabel(code: c.code, count: c.count, locked: c.locked,
                                      current: model.isCurrent(country: c.code), expanded: expanded == c.code)
                    }
                    .buttonStyle(.plain)
                    .opacity(c.locked ? 0.5 : 1)
                    if expanded == c.code {
                        CountryServers(code: c.code)
                            .padding(.leading, 12)
                            .padding(.bottom, 8)
                            .transition(.opacity)
                    }
                }
            }
        }
    }

    private var filtered: [(code: String, count: Int, locked: Bool)] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return model.locations.filter { q.isEmpty || Countries.name($0.code).lowercased().contains(q) || $0.code.lowercased() == q }
    }
}

/// A country (or "anywhere") that connects with one tap: the fastest
/// server there, or the best by the default route's probe.
struct LocationRow: View {
    @EnvironmentObject var model: AppModel
    let code: String?
    let count: Int
    let locked: Bool

    var body: some View {
        Button {
            Task { await model.connect(country: code) }
        } label: {
            LocationLabel(code: code, count: count, locked: locked, current: model.isCurrent(country: code), expanded: nil)
        }
        .buttonStyle(.plain)
        .disabled(locked || model.busy)
        .opacity(locked ? 0.5 : 1)
    }
}

/// A country's line. `expanded` nil means the row connects instead of
/// opening.
struct LocationLabel: View {
    @EnvironmentObject var model: AppModel
    let code: String?
    let count: Int
    let locked: Bool
    let current: Bool
    let expanded: Bool?

    var body: some View {
        HStack(spacing: 12) {
            Text(code.map(Countries.flag) ?? "⚡️").font(.title2)
            VStack(alignment: .leading, spacing: 2) {
                Text(code.map(Countries.name) ?? "Fastest anywhere")
                Text(locked ? "Not in your plan" : "\(count) server\(count == 1 ? "" : "s")")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if current && model.status.connected {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
            }
            if locked {
                Image(systemName: "lock.fill").foregroundStyle(.secondary)
            }
            if let open = expanded {
                Image(systemName: "chevron.right")
                    .foregroundStyle(.tertiary)
                    .rotationEffect(.degrees(open ? 90 : 0))
            } else if !(current && model.status.connected) && !locked {
                Image(systemName: "bolt.fill").foregroundStyle(.teal)
            }
        }
        .padding(.vertical, 8)
        .contentShape(Rectangle())
    }
}

/// One country's choices, shown under its row: the fastest server, the
/// best by probe, and every server to pick by hand. Opening it pings the
/// servers.
struct CountryServers: View {
    @EnvironmentObject var model: AppModel
    let code: String
    @State private var showPaid = false
    @State private var showAll = false
    @State private var pinging = false

    private static let firstPage = 25

    private var servers: [ServerInfo] {
        model.servers.filter { $0.country == code && (showPaid || $0.inPlan) }
            .sorted { a, b in
                if a.online != b.online { return a.online }
                if a.inPlan != b.inPlan { return a.inPlan }
                return a.score < b.score
            }
    }

    var body: some View {
        let sel = model.settings.defaultSelection
        let all = servers
        let shown = showAll ? all : Array(all.prefix(Self.firstPage))
        VStack(alignment: .leading, spacing: 0) {
            Button {
                Task { await model.connect(selection: Selection(mode: .fastest, country: code, secureCore: sel.secureCore)) }
            } label: {
                ChoiceLabel(title: "Fastest in \(Countries.name(code))", symbol: "bolt.fill",
                            detail: "Proton's best score, picked each time you connect.",
                            current: sel.mode == .fastest && sel.country == code)
            }
            .buttonStyle(.plain)
            .disabled(model.busy)
            if let p = model.probeSelection(country: code) {
                Button {
                    Task { await model.connect(selection: p) }
                } label: {
                    ChoiceLabel(title: "Best by probe", symbol: "gauge.with.dots.needle.67percent",
                                detail: "Tries \(p.probe?.samplePercent ?? 50)% of the servers with your probe and keeps the best.",
                                current: sel.mode == .probe && sel.country == code)
                }
                .buttonStyle(.plain)
                .disabled(model.busy)
            } else {
                NavigationLink {
                    ConnectionSettingsView()
                } label: {
                    ChoiceLabel(title: "Best by probe", symbol: "gauge.with.dots.needle.67percent",
                                detail: "Set up a probe in Protocol and server first.", current: false)
                }
                .buttonStyle(.plain)
            }

            HStack {
                Text("Servers").font(.subheadline.weight(.semibold))
                if pinging { ProgressView().controlSize(.small) }
                Spacer()
                Toggle("Outside my plan", isOn: $showPaid)
                    .font(.caption)
                    #if os(macOS)
                    .toggleStyle(.checkbox)
                    #endif
            }
            .padding(.top, 10)
            .padding(.bottom, 4)

            ForEach(shown) { srv in
                Divider()
                HStack(spacing: 8) {
                    Button {
                        Task { await model.connect(server: srv) }
                    } label: {
                        ServerRow(server: srv,
                                  current: sel.mode == .manual && sel.server == srv.name,
                                  ping: model.pings[srv.name],
                                  probe: model.lastProbe[srv.name],
                                  rate: model.rates[srv.name],
                                  pinged: !pinging,
                                  speed: model.speeds[srv.name],
                                  testing: model.speedTesting == srv.name)
                    }
                    .buttonStyle(.plain)
                    .disabled(!srv.inPlan || !srv.online || model.busy)
                    Button {
                        Task { await model.speedTest(server: srv.name) }
                    } label: {
                        Image(systemName: "speedometer")
                    }
                    .buttonStyle(.borderless)
                    .help("Test this server's speed (about 15 seconds, up to 35 MB)")
                    .disabled(!srv.inPlan || !srv.online || model.speedTesting != nil)
                }
            }
            if all.isEmpty {
                Text("No servers here in your plan.").font(.caption).foregroundStyle(.secondary).padding(.vertical, 6)
            } else if all.count > shown.count {
                Button("Show all \(all.count) servers") { showAll = true }
                    .buttonStyle(.borderless)
                    .padding(.vertical, 6)
            }
            Text(model.status.connected
                 ? "Ping is the time to open a connection to the server, measured while the VPN is on, so it can include the trip through the VPN. \"now\" is live traffic on the servers you use. The speedometer runs a speed test on one server."
                 : "Ping is the time to open a connection to the server. \"now\" is live traffic on the servers you use. The speedometer runs a speed test on one server. Picking a server keeps the default route on it until you choose something else.")
                .font(.caption2).foregroundStyle(.secondary)
                .padding(.top, 6)
        }
        .task(id: code) {
            pinging = true
            await model.ping(country: code)
            pinging = false
        }
    }
}

struct ChoiceLabel: View {
    let title: String
    let symbol: String
    let detail: String
    let current: Bool

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol).foregroundStyle(.teal).frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if current { Image(systemName: "checkmark").foregroundStyle(.green) }
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
    }
}

/// One server: name and features, then city, load, ping, the last probe and
/// live speed. A dash stands for a value that isn't known.
struct ServerRow: View {
    let server: ServerInfo
    let current: Bool
    var ping: Double?
    var probe: ProbeLine?
    var rate: TransferRate?
    var pinged = true
    var speed: SpeedResult?
    var testing = false

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(server.name).font(.body.monospacedDigit())
                    ForEach(ServerFeature.of(server.features), id: \.self) { f in
                        Text(f).font(.caption2).padding(.horizontal, 5).padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.15), in: Capsule())
                    }
                }
                Text(ServerStats.line(server: server, ping: ping, probe: probe, rate: rate, pinged: pinged,
                                      speed: speed, testing: testing))
                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            }
            Spacer()
            if current {
                Image(systemName: "checkmark").foregroundStyle(.green)
            } else if !server.inPlan {
                Image(systemName: "lock.fill").foregroundStyle(.secondary)
            } else {
                LoadBar(load: server.load).frame(width: 40, height: 4)
            }
        }
        .padding(.vertical, 6)
        .opacity(server.inPlan && server.online ? 1 : 0.5)
        .contentShape(Rectangle())
    }
}

struct LoadBar: View {
    let load: Int
    var body: some View {
        GeometryReader { g in
            ZStack(alignment: .leading) {
                Capsule().fill(Color.secondary.opacity(0.2))
                Capsule().fill(load < 60 ? Color.green : load < 85 ? Color.orange : Color.red)
                    .frame(width: g.size.width * CGFloat(min(max(load, 0), 100)) / 100)
            }
        }
    }
}

/// Settings, domain sets, the log and the account.
struct MoreLinks: View {
    var body: some View {
        Card {
            VStack(spacing: 0) {
                link("Protocol and server", "slider.horizontal.3") { ConnectionSettingsView() }
                Divider()
                link("Domain sets", "point.3.connected.trianglepath.dotted") { DomainSetsView() }
                Divider()
                #if os(macOS)
                link("Proxies", "arrow.triangle.branch") { ProxiesView() }
                Divider()
                #endif
                link("Configuration as text", "curlybraces") { ConfigTextView() }
                Divider()
                link("Log", "doc.plaintext") { LogView() }
                Divider()
                link("Account", "person.crop.circle") { AccountView() }
            }
        }
    }

    private func link<D: View>(_ title: String, _ symbol: String, @ViewBuilder _ dest: () -> D) -> some View {
        NavigationLink {
            dest()
        } label: {
            HStack {
                Label(title, systemImage: symbol)
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
            }
            .padding(.vertical, 8)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

struct AccountView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            LabeledContent("Signed in as", value: model.status.username ?? "")
            LabeledContent("Plan", value: model.status.plan ?? "")
            LabeledContent("Engine", value: model.client.kindLabel)
            LabeledContent("App identity sent to Proton", value: model.status.appVersion ?? "")
            Button("Sign out", role: .destructive) { Task { await model.signOut() } }
        }
        .formStyle(.grouped)
        .navigationTitle("Account")
    }
}

/// A rounded panel.
struct Card<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}

enum Bytes {
    static func text(_ v: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(v), countStyle: .binary)
    }
}

