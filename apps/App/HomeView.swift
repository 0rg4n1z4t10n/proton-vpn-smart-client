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

/// Countries to connect to, the ones in the plan first.
struct LocationList: View {
    @EnvironmentObject var model: AppModel
    @Binding var search: String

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
                    LocationRow(code: c.code, count: c.count, locked: c.locked)
                }
            }
        }
    }

    private var filtered: [(code: String, count: Int, locked: Bool)] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return model.locations.filter { q.isEmpty || Countries.name($0.code).lowercased().contains(q) || $0.code.lowercased() == q }
    }
}

struct LocationRow: View {
    @EnvironmentObject var model: AppModel
    let code: String?
    let count: Int
    let locked: Bool

    private var isCurrent: Bool {
        let sel = model.settings.defaultSelection
        return sel.mode != .manual && sel.mode != .direct && (sel.country ?? "") == (code ?? "")
    }

    var body: some View {
        Button {
            Task { await model.connect(country: code) }
        } label: {
            HStack(spacing: 12) {
                Text(code.map(Countries.flag) ?? "⚡️").font(.title2)
                VStack(alignment: .leading, spacing: 2) {
                    Text(code.map(Countries.name) ?? "Fastest anywhere")
                    Text(locked ? "Not in your plan" : "\(count) server\(count == 1 ? "" : "s")")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if isCurrent && model.status.connected {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                } else if locked {
                    Image(systemName: "lock.fill").foregroundStyle(.secondary)
                } else {
                    Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                }
            }
            .padding(.vertical, 8)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(locked || model.busy)
        .opacity(locked ? 0.5 : 1)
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
