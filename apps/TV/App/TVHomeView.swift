import SwiftUI

// The signed-in home screen on Apple TV, laid out like the macOS and iOS
// one: the connection as one large control with Quick connect on the left,
// and on the right the countries to connect to (those outside the plan
// locked), then settings, the configuration as text, the log and the
// account. The remote moves between the two columns.

struct TVHomeView: View {
    @EnvironmentObject var model: AppModel
    @State private var search = ""
    @State private var expanded: String?

    var body: some View {
        HStack(alignment: .top, spacing: 60) {
            TVStatusHero()
                .frame(width: 560)
                .padding(.top, 40)
            List {
                let sets = (model.settings.domainSets ?? []).filter(\.enabled)
                if !sets.isEmpty {
                    Section("Routes") {
                        TVRouteRow(id: "", name: "Everything Else")
                        ForEach(sets) { TVRouteRow(id: $0.id, name: $0.name) }
                    }
                }
                Section("Locations") {
                    TextField("Search countries", text: $search)
                        .autocorrectionDisabled()
                    Toggle("Include Locations Outside My Plan", isOn: $model.showUnavailable)
                    if !model.serversLoaded {
                        HStack(spacing: 20) {
                            ProgressView()
                            Text("Loading countries…").foregroundStyle(.secondary)
                        }
                        .focusable()
                    } else if search.isEmpty {
                        TVLocationRow(code: nil, countText: "\(model.serverTotals.available)/\(model.serverTotals.total) servers", locked: false)
                    }
                    ForEach(filtered) { c in
                        TVCountryRow(code: c.code, countText: c.countText, locked: c.locked, expanded: expanded == c.code) {
                            expanded = expanded == c.code ? nil : c.code
                        }
                        if expanded == c.code {
                            TVCountryServers(code: c.code)
                        }
                    }
                    Button {
                        Task { await model.loadServers(refresh: true) }
                    } label: {
                        Label("Refresh Server List", systemImage: "arrow.clockwise")
                    }
                }
            }
        }
        .padding(.horizontal, 40)
    }

    private var filtered: [LocationInfo] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return model.visibleLocations.filter { q.isEmpty || Countries.name($0.code).lowercased().contains(q) || $0.code.lowercased() == q }
    }
}

/// The connection as one round button, with what it connects to, how long
/// it has been up, the traffic, and Quick connect.
struct TVStatusHero: View {
    @EnvironmentObject var model: AppModel
    private let size: CGFloat = 300

    private var state: TVHeroState {
        if model.busy { return .working }
        if model.status.connected {
            let ready = model.status.paths?.contains { $0.server != nil } ?? false
            if !ready && !model.vpnSets.isEmpty { return .working }
            return model.rulesOnly ? .rules : (ready ? .protected : .working)
        }
        return .unprotected
    }

    var body: some View {
        VStack(spacing: 28) {
            Button {
                Task { model.status.connected ? await model.disconnect() : await model.connect() }
            } label: {
                ZStack {
                    Circle().fill(state.color.opacity(0.14))
                    Circle().strokeBorder(state.color, lineWidth: size * 0.05)
                    if state == .working {
                        ProgressView()
                    } else {
                        Image(systemName: state.symbol)
                            .font(.system(size: size * 0.34, weight: .semibold))
                            .foregroundStyle(state.color)
                    }
                }
                .frame(width: size, height: size)
                .padding(20)
            }
            .buttonStyle(.card)
            .disabled(model.busy)
            .accessibilityLabel(model.status.connected ? "Disconnect" : "Connect")

            VStack(spacing: 8) {
                Text(state.title).font(.title2.weight(.semibold))
                Text(subtitle)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                if model.status.connected, let since = Dates.parse(model.status.since) {
                    HStack(spacing: 24) {
                        Text(since, style: .timer).monospacedDigit()
                        Text("↓ \(tvBytes(totals.rx))  ↑ \(tvBytes(totals.tx))").monospacedDigit()
                    }
                    .font(.callout)
                    .foregroundStyle(.secondary)
                }
                if model.status.connected, model.settings.portForwarding == true {
                    Text(model.status.forwardedPort.map { "Forwarded port \($0)" } ?? (model.status.portForwardError ?? "Asking for a forwarded port…"))
                        .font(.callout)
                        .foregroundStyle(model.status.forwardedPort == nil ? Color.orange : Color.secondary)
                }
            }

            if !model.status.connected {
                Button {
                    Task { await model.quickConnect() }
                } label: {
                    Label("Quick Connect", systemImage: "bolt.fill").frame(minWidth: 320)
                }
                .disabled(model.busy)
            }

            if let e = model.errorMessage {
                Text(e).font(.callout).foregroundStyle(.red).multilineTextAlignment(.center)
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

/// One country to connect to; nil is the fastest server anywhere.
struct TVLocationRow: View {
    @EnvironmentObject var model: AppModel
    let code: String?
    let countText: String
    let locked: Bool

    private var isCurrent: Bool {
        let sel = model.settings.defaultSelection
        return sel.mode != .manual && sel.mode != .direct && (sel.country ?? "") == (code ?? "")
    }

    var body: some View {
        Button {
            Task { await model.connect(country: code) }
        } label: {
            HStack(spacing: 20) {
                Text(code.map(Countries.flag) ?? "⚡️").font(.title2)
                VStack(alignment: .leading, spacing: 2) {
                    Text(code.map(Countries.name) ?? "Fastest Anywhere")
                    Text(countText)
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if isCurrent && model.status.connected {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                } else if locked {
                    Image(systemName: "lock.fill").foregroundStyle(.secondary)
                }
            }
        }
        .disabled(locked || model.busy)
        .opacity(locked ? 0.5 : 1)
    }
}

struct TVAccountView: View {
    @EnvironmentObject var model: AppModel
    @State private var confirmSignOut = false

    var body: some View {
        List {
            TVInfoRow(label: "Signed In As", value: model.status.username ?? "")
            TVInfoRow(label: "Plan", value: model.status.plan ?? "")
            TVInfoRow(label: "Engine", value: model.client.kindLabel)
            TVInfoRow(label: "App Identity Sent to Proton", value: model.status.appVersion ?? "")
            Button("Sign Out", role: .destructive) { confirmSignOut = true }
        }
        .navigationTitle("Account")
        .confirmationDialog("Sign out of Proton?", isPresented: $confirmSignOut) {
            Button("Sign Out", role: .destructive) { Task { await model.signOut() } }
        }
    }
}

/// The whole configuration as text. Apple TV has no multi-line editor or
/// files, so it's shown read-only, and new text can be entered in one field
/// (an iPhone's keyboard can paste into it).
struct TVConfigTextView: View {
    @EnvironmentObject var model: AppModel
    @State private var text = ""
    @State private var replacement = ""
    @State private var note: String?

    var body: some View {
        List {
            Section {
                TextField("Paste a configuration to replace this one", text: $replacement)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("Save Pasted Configuration") { Task { await save() } }
                    .disabled(replacement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.busy)
                if let e = model.errorMessage {
                    Text(e).foregroundStyle(.red)
                } else if let note {
                    Text(note).foregroundStyle(.secondary)
                }
            } footer: {
                Text("SmartVPN checks the text before saving it, so a typo shows as an error and nothing changes.")
            }
            Section("Current Configuration") {
                ForEach(Array(text.split(separator: "\n", omittingEmptySubsequences: false).enumerated()), id: \.offset) { _, line in
                    Text(String(line))
                        .font(.system(.caption, design: .monospaced))
                        .focusable()
                }
            }
        }
        .navigationTitle("Configuration")
        .task { await load() }
    }

    private func load() async {
        if let s = await model.exportConfig() { text = s }
    }

    private func save() async {
        if let s = await model.importConfig(replacement) {
            text = s
            replacement = ""
            note = "Saved."
        }
    }
}

enum TVHeroState {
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

func tvBytes(_ v: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(v), countStyle: .binary)
}


/// A country that opens in place to show its choices and servers.
struct TVCountryRow: View {
    @EnvironmentObject var model: AppModel
    let code: String
    let countText: String
    let locked: Bool
    let expanded: Bool
    let toggle: () -> Void

    var body: some View {
        Button(action: toggle) {
            HStack(spacing: 20) {
                Text(Countries.flag(code)).font(.title2)
                VStack(alignment: .leading, spacing: 2) {
                    Text(Countries.name(code))
                    Text(countText)
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if model.isCurrent(country: code) && model.status.connected {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                }
                if locked {
                    Image(systemName: "lock.fill").foregroundStyle(.secondary)
                }
                Image(systemName: expanded ? "chevron.down" : "chevron.right").foregroundStyle(.secondary)
            }
        }
        .opacity(locked ? 0.5 : 1)
    }
}

/// The rows under an opened country: fastest, best by probe, then each
/// server with load, ping, the last probe and live speed.
struct TVCountryServers: View {
    @EnvironmentObject var model: AppModel
    let code: String
    @State private var showAll = false

    private var servers: [ServerInfo] { model.listedServers(in: code) }

    var body: some View {
        let sel = model.settings.defaultSelection
        let all = servers
        let shown = showAll ? all : Array(all.prefix(20))
        Group {
            Button {
                Task { await model.connect(selection: Selection(mode: .fastest, country: code, secureCore: sel.secureCore)) }
            } label: {
                TVChoiceLabel(title: "Fastest in \(Countries.name(code))", symbol: "bolt.fill",
                              current: sel.mode == .fastest && sel.country == code)
            }
            .disabled(model.busy)
            if let p = model.probeSelection(country: code) {
                Button {
                    Task { await model.connect(selection: p) }
                } label: {
                    TVChoiceLabel(title: "Best by Probe (\(p.probe?.samplePercent ?? 50)% of servers)", symbol: "gauge.with.dots.needle.67percent",
                                  current: sel.mode == .probe && sel.country == code)
                }
                .disabled(model.busy)
            }
            Text("Press and hold a server to test its speed.")
                .font(.caption).foregroundStyle(.secondary)
                .padding(.leading, 40)
            ForEach(shown) { srv in
                Button {
                    Task { await model.connect(server: srv) }
                } label: {
                    HStack(spacing: 20) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 10) {
                                Text(srv.name)
                                ForEach(ServerFeature.of(srv.features), id: \.self) { f in
                                    Text(f).font(.caption2).padding(.horizontal, 8).padding(.vertical, 2)
                                        .background(Color.secondary.opacity(0.2), in: Capsule())
                                }
                            }
                            if let city = srv.city, !city.isEmpty {
                                Text(city).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        ServerTrailing(server: srv, current: sel.mode == .manual && sel.server == srv.name,
                                       ping: model.pings[srv.name], pinging: model.pinging.contains(srv.name),
                                       extras: ServerStats.extras(probe: model.lastProbe[srv.name], rate: model.rates[srv.name],
                                                                  speed: model.speeds[srv.name], state: model.speedState(srv.name)),
                                       meterWidth: 80)
                    }
                    .padding(.leading, 40)
                }
                .disabled(!srv.inPlan || !srv.online || model.busy)
                .opacity(srv.inPlan && srv.online ? 1 : 0.5)
                .contextMenu {
                    switch model.speedState(srv.name) {
                    case .idle:
                        Button {
                            model.speedTest(server: srv.name)
                        } label: {
                            Label("Test Speed", systemImage: "speedometer")
                        }
                    case .queued:
                        Button {
                            model.cancelSpeedTest(server: srv.name)
                        } label: {
                            Label("Remove from Speed Test Queue", systemImage: "clock")
                        }
                    case .running:
                        Button {
                            model.cancelSpeedTest(server: srv.name)
                        } label: {
                            Label("Stop Speed Test", systemImage: "stop.circle")
                        }
                    }
                }
            }
            if all.count > shown.count {
                Button("Show All \(all.count) Servers") { showAll = true }
                    .padding(.leading, 40)
            }
        }
        .task(id: code) {
            await model.ping(country: code)
        }
    }
}

struct TVChoiceLabel: View {
    let title: String
    let symbol: String
    let current: Bool

    var body: some View {
        HStack(spacing: 20) {
            Image(systemName: symbol).frame(width: 40)
            Text(title)
            Spacer()
            if current { Image(systemName: "checkmark").foregroundStyle(.green) }
        }
        .padding(.leading, 40)
    }
}


/// One route on the TV: its name and choice, the server it uses now, its
/// traffic, and how many resolved addresses follow it.
struct TVRouteRow: View {
    @EnvironmentObject var model: AppModel
    let id: String
    let name: String

    var body: some View {
        let sel = model.selection(forRoute: id)
        let path = model.status.paths?.first { $0.id == id }
        let direct = sel?.mode == .direct
        HStack(alignment: .top, spacing: 20) {
            VStack(alignment: .leading, spacing: 4) {
                Text(name)
                Text(sel.map(model.routeLabel) ?? "").font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 4) {
                if direct {
                    Text("Direct").foregroundStyle(.secondary)
                } else if !model.status.connected {
                    Text("Not Connected").foregroundStyle(.secondary)
                } else if let s = path?.server {
                    Text("\(Countries.flag(path?.country ?? "")) \(s)")
                } else {
                    Text("Connecting…").foregroundStyle(.secondary)
                }
                if model.status.connected, let p = path, !direct {
                    HStack(spacing: 16) {
                        Text("↓ \(tvBytes(p.rxBytes ?? 0)) ↑ \(tvBytes(p.txBytes ?? 0))")
                        if let n = p.pinnedAddresses, n > 0, !id.isEmpty {
                            Text("\(n) resolved address\(n == 1 ? "" : "es")")
                        }
                    }
                    .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .focusable()
    }
}
