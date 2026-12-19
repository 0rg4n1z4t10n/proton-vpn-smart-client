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
            VStack(spacing: 16) {
                StatusHeader()
                RoutesSummary()
                LocationList(search: $search)
            }
            .padding()
            .frame(maxWidth: 680)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Connect")
    }
}

/// The connection at the top of Connect: state, where traffic goes, one
/// button to connect or disconnect, and live figures underneath.
struct StatusHeader: View {
    @EnvironmentObject var model: AppModel
    /// The menu bar's smaller version, without the card around it.
    var compact = false

    private var state: HeroState {
        if model.busy { return .working }
        if model.status.connected {
            let ready = model.status.paths?.contains { $0.server != nil } ?? false
            if !ready && !model.vpnSets.isEmpty { return .working }
            return model.rulesOnly ? .rules : (ready ? .protected : .working)
        }
        return .unprotected
    }

    var body: some View {
        if compact {
            content
        } else {
            Card { content }
        }
    }

    private var content: some View {
            VStack(alignment: .leading, spacing: compact ? 10 : 12) {
                HStack(spacing: compact ? 10 : 14) {
                    ZStack {
                        RoundedRectangle(cornerRadius: compact ? 9 : 12, style: .continuous)
                            .fill(state.color)
                        if state == .working {
                            ProgressView().tint(.white).controlSize(compact ? .small : .regular)
                        } else {
                            Image(systemName: state.symbol)
                                .font(.system(size: compact ? 17 : 22, weight: .semibold))
                                .foregroundStyle(.white)
                        }
                    }
                    .frame(width: compact ? 36 : 48, height: compact ? 36 : 48)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(state.title).font(compact ? .headline : .title3.weight(.semibold))
                        Text(subtitle)
                            .font(compact ? .caption : .subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    Spacer(minLength: 8)
                    Button {
                        Task { model.status.connected ? await model.disconnect() : await model.connect() }
                    } label: {
                        Text(model.status.connected ? "Disconnect" : "Connect")
                            .frame(minWidth: 96)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(model.status.connected ? .red : .teal)
                    .controlSize(compact ? .regular : .large)
                    .disabled(model.busy)
                }

                if model.status.connected {
                    Divider()
                    HStack(spacing: 0) {
                        Metric(title: "Connected") {
                            if let since = Dates.parse(model.status.since) {
                                Text(since, style: .timer)
                            } else {
                                Text("—")
                            }
                        }
                        Metric(title: "Total Down") { Text(Bytes.text(totals.rx)) }
                        Metric(title: "Total Up") { Text(Bytes.text(totals.tx)) }
                        if model.settings.portForwarding == true {
                            Metric(title: "Port") { Text(model.status.forwardedPort.map { String($0) } ?? "…") }
                        }
                    }
                    if model.settings.portForwarding == true, model.status.forwardedPort == nil, let e = model.status.portForwardError {
                        Text(e).font(.caption).foregroundStyle(.orange)
                    }
                }
                if !compact {
                    Divider()
                    EverythingElseControl()
                }

                if let e = model.errorMessage {
                    Text(e).font(.footnote).foregroundStyle(.red)
                } else if let d = model.daemon?.lastError, !d.isEmpty {
                    Text(d).font(.footnote).foregroundStyle(.red)
                }
            }
    }

    private var subtitle: String {
        let proto = VPNProtocol(rawValue: model.status.`protocol` ?? "")?.label ?? "WireGuard"
        let tr = Transport(rawValue: model.status.transport ?? "")?.label ?? ""
        if model.rulesOnly {
            let names = model.vpnSets.map(\.name)
            if names.isEmpty { return "No VPN: no domain set uses it, and everything else goes direct" }
            let list = names.count <= 2 ? names.joined(separator: " and ") : "\(names[0]), \(names[1]) and \(names.count - 2) more"
            return model.status.connected
                ? "\(list) through the VPN · everything else direct"
                : "When connected: \(list) through the VPN, everything else direct"
        }
        if model.status.connected {
            if let p = model.status.paths?.first(where: { $0.id.isEmpty }), let server = p.server {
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

/// A small labeled figure in the status header.
struct Metric<Value: View>: View {
    let title: String
    @ViewBuilder let value: () -> Value

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title.uppercased()).font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            value().font(.callout.monospacedDigit())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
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
                    Label("Quick Connect", systemImage: "bolt.fill")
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
    case protected, rules, unprotected, working
    var color: Color {
        switch self {
        case .protected: return .green
        case .rules: return .blue
        case .unprotected: return .orange
        case .working: return .secondary
        }
    }
    var symbol: String {
        switch self {
        case .protected: return "lock.shield.fill"
        case .rules: return "arrow.triangle.branch"
        case .unprotected: return "power"
        case .working: return "hourglass"
        }
    }
    var title: String {
        switch self {
        case .protected: return "Protected"
        case .rules: return "Rules Only"
        case .unprotected: return "Not Protected"
        case .working: return "Connecting…"
        }
    }
}

/// Where traffic goes: everything else, then each domain set, with the
/// server it uses now and its traffic. Shown when there are domain sets.
struct RoutesSummary: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let sets = (model.settings.domainSets ?? []).filter(\.enabled)
        if !sets.isEmpty {
            Card {
                VStack(alignment: .leading, spacing: 0) {
                    Text("Routes").font(.headline).padding(.bottom, 6)
                    RouteRow(id: "", name: "Everything Else")
                    ForEach(sets) { set in
                        Divider()
                        RouteRow(id: set.id, name: set.name)
                    }
                }
            }
        }
    }
}

/// One route: its name and choice, the server it uses now, its traffic,
/// and how many resolved addresses follow it.
struct RouteRow: View {
    @EnvironmentObject var model: AppModel
    let id: String
    let name: String

    var body: some View {
        let sel = model.selection(forRoute: id)
        let path = model.status.paths?.first { $0.id == id }
        let direct = sel?.mode == .direct
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: direct ? "arrow.up.right" : "lock.fill")
                .foregroundStyle(direct ? Color.secondary : Color.green)
                .frame(width: 20, height: 20)
            VStack(alignment: .leading, spacing: 3) {
                Text(name)
                Text(sel.map(model.routeLabel) ?? "")
                    .font(.caption).foregroundStyle(.secondary)
                if let e = path?.error, !e.isEmpty {
                    Text(e).font(.caption).foregroundStyle(.orange)
                }
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 3) {
                if direct {
                    Text("Direct").foregroundStyle(.secondary)
                } else if !model.status.connected {
                    Text("Not Connected").foregroundStyle(.secondary)
                } else if let s = path?.server {
                    Text("\(Countries.flag(path?.country ?? "")) \(s)").monospacedDigit()
                } else {
                    Text("Connecting…").foregroundStyle(.secondary)
                }
                if model.status.connected, let p = path, !direct {
                    HStack(spacing: 8) {
                        Text("↓ \(Bytes.text(p.rxBytes ?? 0)) ↑ \(Bytes.text(p.txBytes ?? 0))")
                        if let n = p.pinnedAddresses, n > 0, !id.isEmpty {
                            Text("\(n) resolved address\(n == 1 ? "" : "es")")
                                .help("IP addresses that this set's domains resolved to; traffic to them follows this route.")
                        }
                    }
                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 8)
    }
}

/// Where everything outside the domain sets goes: straight to the
/// internet, or through the VPN by the default route's choice.
struct EverythingElseControl: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        HStack {
            Text("Everything Else").font(.callout)
            Spacer()
            Menu {
                Button("Direct (No VPN)") { Task { await model.setEverythingElseDirect() } }
                Button("Fastest Anywhere") { Task { await model.setEverythingElse(Selection(mode: .fastest)) } }
                if let c = model.lastVPNCountry {
                    Button("Fastest in \(Countries.name(c))") { Task { await model.setEverythingElse(Selection(mode: .fastest, country: c)) } }
                }
                Divider()
                Text("Or pick a location below")
            } label: {
                Text(model.routeLabel(model.settings.defaultSelection))
            }
            #if os(macOS)
            .menuStyle(.borderlessButton)
            .fixedSize()
            #endif
            .disabled(model.busy)
        }
    }
}

/// Countries to connect to, the ones in the plan first. Tapping a country
/// opens it in place: the fastest server there, the best by probe, then its
/// servers with load, ping, the last probe and speed.
struct LocationList: View {
    @EnvironmentObject var model: AppModel
    @Binding var search: String
    @State private var expanded: String?

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 12) {
                    Text("Locations").font(.headline)
                    Spacer()
                    LocationFilterMenu()
                    Button {
                        Task { await model.loadServers(refresh: true) }
                    } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(.borderless)
                    .help("Refresh Server List")
                }
                .padding(.bottom, 8)
                if model.rulesOnly {
                    Text("Everything else goes direct now. Picking a location here sends it through the VPN.")
                        .font(.caption).foregroundStyle(.secondary)
                        .padding(.bottom, 8)
                }
                TextField("Search countries", text: $search)
                    .textFieldStyle(.roundedBorder)
                    .padding(.bottom, 8)
                if !model.serversLoaded {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Loading countries…").foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 8)
                } else {
                    let t = model.serverTotals
                    LocationRow(code: nil, countText: "\(t.available)/\(t.total) servers", locked: false)
                }
                ForEach(model.serversLoaded ? filtered : []) { c in
                    Divider()
                    Button {
                        withAnimation(.easeInOut(duration: 0.2)) {
                            expanded = expanded == c.code ? nil : c.code
                        }
                    } label: {
                        LocationLabel(code: c.code, countText: c.countText, locked: c.locked,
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

    private var filtered: [LocationInfo] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return model.visibleLocations.filter { q.isEmpty || Countries.name($0.code).lowercased().contains(q) || $0.code.lowercased() == q }
    }
}

/// The Locations filter: whether countries and servers outside the plan
/// are listed. The icon fills while they are.
struct LocationFilterMenu: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Menu {
            Toggle("Include Locations Outside My Plan", isOn: $model.showUnavailable)
        } label: {
            Image(systemName: model.showUnavailable
                  ? "line.3.horizontal.decrease.circle.fill"
                  : "line.3.horizontal.decrease.circle")
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        #endif
        .help("Filter Locations")
    }
}

/// A country (or "anywhere") that connects with one tap: the fastest
/// server there, or the best by the default route's probe.
struct LocationRow: View {
    @EnvironmentObject var model: AppModel
    let code: String?
    let countText: String
    let locked: Bool

    var body: some View {
        Button {
            Task { await model.connect(country: code) }
        } label: {
            LocationLabel(code: code, countText: countText, locked: locked, current: model.isCurrent(country: code), expanded: nil)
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
    let countText: String
    let locked: Bool
    let current: Bool
    let expanded: Bool?

    var body: some View {
        HStack(spacing: 12) {
            Text(code.map(Countries.flag) ?? "⚡️").font(.title2)
            VStack(alignment: .leading, spacing: 2) {
                Text(code.map(Countries.name) ?? "Fastest Anywhere")
                Text(countText).font(.caption).foregroundStyle(.secondary)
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
    @State private var showAll = false

    private static let firstPage = 25

    private var servers: [ServerInfo] { model.listedServers(in: code) }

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
                    ChoiceLabel(title: "Best by Probe", symbol: "gauge.with.dots.needle.67percent",
                                detail: "Tries \(p.probe?.samplePercent ?? 50)% of the servers with your probe and keeps the best.",
                                current: sel.mode == .probe && sel.country == code)
                }
                .buttonStyle(.plain)
                .disabled(model.busy)
            } else {
                NavigationLink {
                    ConnectionSettingsView()
                } label: {
                    ChoiceLabel(title: "Best by Probe", symbol: "gauge.with.dots.needle.67percent",
                                detail: "Set up a probe in Protocol and Servers first.", current: false)
                }
                .buttonStyle(.plain)
            }

            HStack {
                Text("Servers").font(.subheadline.weight(.semibold))
                Spacer()
            }
            .padding(.top, 10)
            .padding(.bottom, 4)

            ForEach(shown) { srv in
                Divider()
                HStack(alignment: .top, spacing: 10) {
                    Button {
                        Task { await model.connect(server: srv) }
                    } label: {
                        ServerRow(server: srv,
                                  current: sel.mode == .manual && sel.server == srv.name,
                                  ping: model.pings[srv.name],
                                  probe: model.lastProbe[srv.name],
                                  rate: model.rates[srv.name],
                                  pinged: !model.pinging.contains(srv.name),
                                  speed: model.speeds[srv.name],
                                  speedState: model.speedState(srv.name))
                    }
                    .buttonStyle(.plain)
                    .disabled(!srv.inPlan || !srv.online || model.busy)
                    SpeedTestButton(server: srv)
                        .padding(.top, 8)
                }
            }
            if all.isEmpty {
                Text("No Servers Available in Your Plan").font(.caption).foregroundStyle(.secondary).padding(.vertical, 6)
            } else if all.count > shown.count {
                Button("Show All \(all.count) Servers") { showAll = true }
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
            await model.ping(country: code)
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

/// One server: name, features and city on the left; stats, ping and load
/// on the right, the load's percentage under its bar on the city's line.
struct ServerRow: View {
    let server: ServerInfo
    let current: Bool
    var ping: Double?
    var probe: ProbeLine?
    var rate: TransferRate?
    var pinged = true
    var speed: SpeedResult?
    var speedState: SpeedState = .idle

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(server.name).font(.body.monospacedDigit())
                    ForEach(ServerFeature.of(server.features), id: \.self) { f in
                        Text(f).font(.caption2).padding(.horizontal, 5).padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.15), in: Capsule())
                    }
                }
                if let city = server.city, !city.isEmpty {
                    Text(city).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            ServerTrailing(server: server, current: current, ping: ping, pinging: !pinged,
                           extras: ServerStats.extras(probe: probe, rate: rate, speed: speed, state: speedState))
        }
        .padding(.vertical, 6)
        .opacity(server.inPlan && server.online ? 1 : 0.5)
        .contentShape(Rectangle())
    }
}

/// Starts a speed test, queues one, or cancels it.
struct SpeedTestButton: View {
    @EnvironmentObject var model: AppModel
    let server: ServerInfo

    var body: some View {
        let state = model.speedState(server.name)
        Button {
            switch state {
            case .idle: model.speedTest(server: server.name)
            case .queued, .running: model.cancelSpeedTest(server: server.name)
            }
        } label: {
            switch state {
            case .idle: Image(systemName: "speedometer")
            case .queued: Image(systemName: "clock")
            case .running: Image(systemName: "stop.circle")
            }
        }
        .buttonStyle(.borderless)
        .help(state == .idle ? "Test Speed (about 15 seconds, up to 35 MB)" : state == .queued ? "Remove from Queue" : "Stop Speed Test")
        .disabled(!server.inPlan || !server.online)
    }
}

struct AccountView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            LabeledContent("Signed In As", value: model.status.username ?? "")
            LabeledContent("Plan", value: model.status.plan ?? "")
            LabeledContent("Engine", value: model.client.kindLabel)
            LabeledContent("App Identity Sent to Proton", value: model.status.appVersion ?? "")
            Button("Sign Out", role: .destructive) { Task { await model.signOut() } }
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

