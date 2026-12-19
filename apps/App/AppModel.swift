import Foundation
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    let client: EngineClient

    @Published var status = EngineStatus()
    @Published var settings = Settings()
    @Published var servers: [ServerInfo] = []
    @Published var daemon: DaemonInfo?
    @Published var errorMessage: String?
    @Published var busy = false
    @Published var needs2FA = false
    @Published var humanVerification: HumanVerification?
    /// The log lines shown, oldest first, at most `logLimit`.
    @Published var logs: [LogLine] = []
    private var logNext: UInt64?
    static let logLimit = 2000
    /// Round-trip times in milliseconds by server name, measured when a
    /// country is opened.
    @Published var pings: [String: Double] = [:]
    /// Servers whose ping is on its way.
    @Published var pinging: Set<String> = []
    /// Live transfer rates in bytes per second by server name, for the
    /// servers carrying traffic now.
    @Published var rates: [String: TransferRate] = [:]
    /// Speed test results by server name, and the server being tested now.
    @Published var speeds: [String: SpeedResult] = [:]
    @Published var speedTesting: String?
    /// Servers waiting for a speed test, in order.
    @Published var speedQueue: [String] = []
    private var speedRunner: Task<Void, Never>?
    /// The server list has loaded at least once.
    @Published var serversLoaded = false
    /// One switch for every list: show countries and servers that the
    /// plan doesn't include.
    @Published var showUnavailable = UserDefaults.standard.bool(forKey: "showUnavailable") {
        didSet { UserDefaults.standard.set(showUnavailable, forKey: "showUnavailable") }
    }
    private var lastCounters: [String: (rx: UInt64, tx: UInt64, at: Date)] = [:]

    private var pollTask: Task<Void, Never>?

    init(client: EngineClient = EngineClients.make()) {
        self.client = client
    }

    var countries: [String] {
        Array(Set(servers.filter { $0.inPlan }.map(\.country))).sorted { Countries.name($0) < Countries.name($1) }
    }

    func cities(in country: String) -> [String] {
        Array(Set(servers.filter { $0.country == country && $0.inPlan }.compactMap(\.city))).sorted()
    }

    /// Every country with servers: the ones with servers in the plan first
    /// (by name), then the others.
    var locations: [LocationInfo] {
        var available: [String: Int] = [:]
        var total: [String: Int] = [:]
        for s in servers {
            total[s.country, default: 0] += 1
            if s.inPlan && s.online { available[s.country, default: 0] += 1 }
        }
        return total.keys.map { LocationInfo(code: $0, available: available[$0] ?? 0, total: total[$0] ?? 0) }
            .sorted { a, b in
                if a.locked != b.locked { return !a.locked }
                return Countries.name(a.code) < Countries.name(b.code)
            }
    }

    /// The countries the lists show: the ones outside the plan only when
    /// the filter says so.
    var visibleLocations: [LocationInfo] {
        showUnavailable ? locations : locations.filter { !$0.locked }
    }

    /// Every server, available in the plan and online, against all of them.
    var serverTotals: (available: Int, total: Int) {
        (servers.filter { $0.inPlan && $0.online }.count, servers.count)
    }

    /// A country's servers for the home lists, usable ones first.
    func listedServers(in country: String) -> [ServerInfo] {
        servers.filter { $0.country == country && (showUnavailable || $0.inPlan) }
            .sorted { a, b in
                if a.online != b.online { return a.online }
                if a.inPlan != b.inPlan { return a.inPlan }
                return a.score < b.score
            }
    }

    /// A short label for where a selection connects.
    func locationLabel(_ sel: Selection) -> String {
        switch sel.mode {
        case .manual: return sel.server ?? "a server"
        case .direct: return "no VPN"
        case .probe: return "\(Countries.flag(sel.country ?? "")) best in \(Countries.name(sel.country ?? "")) by probe"
        case .fastest:
            guard let c = sel.country, !c.isEmpty else { return "fastest anywhere" }
            return "\(Countries.flag(c)) fastest in \(Countries.name(c))"
        }
    }

    /// How a route's choice reads in the lists, in title case.
    func routeLabel(_ sel: Selection) -> String {
        switch sel.mode {
        case .manual: return "Manual · \(sel.server ?? "No Server Picked")"
        case .direct: return "Direct (No VPN)"
        case .probe: return "Best by Probe in \(Countries.name(sel.country ?? ""))"
        case .fastest:
            guard let c = sel.country, !c.isEmpty else { return "Fastest Anywhere" }
            return "Fastest in \(Countries.name(c))"
        }
    }

    /// Everything outside the domain sets skips the VPN.
    var rulesOnly: Bool { settings.defaultSelection.mode == .direct }

    /// The enabled domain sets that go through the VPN.
    var vpnSets: [DomainSet] {
        (settings.domainSets ?? []).filter { $0.enabled && $0.selection.mode != .direct }
    }

    /// The choice behind a route: "" is everything else.
    func selection(forRoute id: String) -> Selection? {
        id.isEmpty ? settings.defaultSelection : settings.domainSets?.first { $0.id == id }?.selection
    }

    /// Sends everything outside the domain sets straight to the internet.
    func setEverythingElseDirect() async {
        await setEverythingElse(Selection(mode: .direct))
    }

    /// Changes where everything outside the domain sets goes, without
    /// connecting.
    func setEverythingElse(_ sel: Selection) async {
        var s = settings
        var new = sel
        new.secureCore = s.defaultSelection.secureCore
        if sel.mode == .direct { new.secureCore = nil }
        s.defaultSelection = new
        if s != settings { await save(s) }
    }

    /// The country the default route last used, kept when it goes direct.
    var lastVPNCountry: String? {
        let c = settings.defaultSelection.country
        return (c?.isEmpty ?? true) ? nil : c
    }

    /// Whether the default route points at a country (nil: anywhere) by
    /// score or probe.
    func isCurrent(country: String?) -> Bool {
        let sel = settings.defaultSelection
        return (sel.mode == .fastest || sel.mode == .probe) && (sel.country ?? "") == (country ?? "")
    }

    /// Connects to the best server anywhere in the plan.
    func quickConnect() async { await connect(country: nil) }

    /// Points the default route at a country (nil for anywhere) and
    /// connects. A probe set up for the default route is kept when the
    /// country changes.
    func connect(country: String?) async {
        var sel = settings.defaultSelection
        if sel.mode == .probe, country != nil, sel.probe != nil {
            sel.country = country
        } else {
            sel = Selection(mode: .fastest, country: country, secureCore: sel.secureCore)
        }
        sel.city = nil
        sel.server = nil
        await connect(selection: sel)
    }

    /// Connects the default route to one server.
    func connect(server: ServerInfo) async {
        await connect(selection: Selection(mode: .manual, country: server.country, server: server.name))
    }

    /// The best server in a country by the probe set up for the default
    /// route; nil when no probe is set up.
    func probeSelection(country: String) -> Selection? {
        guard let probe = settings.defaultSelection.probe, !probe.url.isEmpty else { return nil }
        return Selection(mode: .probe, country: country, secureCore: settings.defaultSelection.secureCore, probe: probe)
    }

    /// Points the default route at a selection and connects.
    func connect(selection sel: Selection) async {
        var s = settings
        s.defaultSelection = sel
        if s != settings { await save(s) }
        if errorMessage == nil && !status.connected { await connect() }
    }

    func servers(in country: String) -> [ServerInfo] {
        servers.filter { $0.country == country && $0.inPlan && $0.online }
    }

    func startPolling() {
        guard pollTask == nil else { return }
        pollTask = Task { [weak self] in
            await self?.loadAll()
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                await self?.refreshStatus()
            }
        }
    }

    func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    func loadAll() async {
        await refreshStatus()
        if let r = try? await client.call(EngineRequest(cmd: "getSettings")), let s = r.settings {
            settings = s
        }
        if status.signedIn { await loadServers(refresh: false) }
    }

    func refreshStatus() async {
        do {
            let r = try await client.send(EngineRequest(cmd: "status"))
            if let s = r.status { status = s; updateRates(s) }
            daemon = r.daemon
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Pings a country's servers (the usable ones first), a few at a time,
    /// and shows each result as soon as it arrives. A ping sends no key
    /// and opens no session; each server has its own short timeout in the
    /// engine, so a slow one never holds up the others.
    func ping(country: String) async {
        let names = servers.filter { $0.country == country && $0.online }
            .sorted { ($0.inPlan ? 0 : 1, $0.score) < ($1.inPlan ? 0 : 1, $1.score) }
            .map(\.name)
        guard !names.isEmpty else { return }
        pinging.formUnion(names)
        defer { pinging.subtract(names) }
        let client = self.client
        await withTaskGroup(of: (String, Double?).self) { group in
            var queue = names[...]
            for _ in 0..<8 {
                guard let name = queue.popFirst() else { break }
                group.addTask { (name, try? await client.call(EngineRequest(cmd: "ping", names: [name])).pings?[name]) }
            }
            while let (name, ms) = await group.next() {
                await MainActor.run {
                    if let ms { self.pings[name] = ms } else { self.pings.removeValue(forKey: name) }
                    self.pinging.remove(name)
                }
                if let more = queue.popFirst() {
                    group.addTask { (more, try? await client.call(EngineRequest(cmd: "ping", names: [more])).pings?[more]) }
                }
            }
        }
    }

    /// Adds a server to the speed test queue. Tests run one at a time: a
    /// short tunnel with the probe key (no new key or certificate), a few
    /// seconds of download and upload.
    func speedTest(server: String) {
        guard speedTesting != server, !speedQueue.contains(server) else { return }
        speedQueue.append(server)
        if speedRunner == nil {
            speedRunner = Task { await self.runSpeedQueue() }
        }
    }

    func speedState(_ server: String) -> SpeedState {
        if speedTesting == server { return .running }
        if speedQueue.contains(server) { return .queued }
        return .idle
    }

    /// Takes a server out of the queue, or stops its test if it is running.
    func cancelSpeedTest(server: String) {
        if let i = speedQueue.firstIndex(of: server) {
            speedQueue.remove(at: i)
        } else if speedTesting == server {
            Task { _ = try? await client.send(EngineRequest(cmd: "speedtestCancel")) }
        }
    }

    private func runSpeedQueue() async {
        while !speedQueue.isEmpty {
            let server = speedQueue.removeFirst()
            speedTesting = server
            do {
                let r = try await client.call(EngineRequest(cmd: "speedtest", server: server))
                if let s = r.speed {
                    if s.error == "cancelled" { speeds.removeValue(forKey: server) } else { speeds[server] = s }
                }
            } catch {
                speeds[server] = SpeedResult(server: server, error: error.localizedDescription)
            }
            speedTesting = nil
        }
        speedRunner = nil
    }

    /// The latest probe result for each server, from every route's last probe.
    var lastProbe: [String: ProbeLine] {
        var out: [String: ProbeLine] = [:]
        for p in status.paths ?? [] {
            for l in p.probe ?? [] where out[l.server] == nil { out[l.server] = l }
        }
        return out
    }

    private func updateRates(_ s: EngineStatus) {
        let now = Date()
        var next: [String: (rx: UInt64, tx: UInt64, at: Date)] = [:]
        var out: [String: TransferRate] = [:]
        for p in s.paths ?? [] {
            guard let server = p.server, let rx = p.rxBytes, let tx = p.txBytes else { continue }
            let key = server
            if let old = lastCounters[key], rx >= old.rx, tx >= old.tx {
                let dt = now.timeIntervalSince(old.at)
                if dt > 0.5 {
                    let prev = out[key] ?? TransferRate(down: 0, up: 0)
                    out[key] = TransferRate(down: prev.down + Double(rx - old.rx) / dt, up: prev.up + Double(tx - old.tx) / dt)
                }
            }
            next[key] = (rx, tx, now)
        }
        lastCounters = next
        rates = out
    }

    func loadServers(refresh: Bool) async {
        do {
            let r = try await client.call(EngineRequest(cmd: "servers", refresh: refresh))
            servers = r.servers ?? []
            serversLoaded = true
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func run(_ work: @escaping () async throws -> Void) async {
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            try await work()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func signIn(username: String, password: String, hvToken: String? = nil, hvType: String? = nil, appVersion: String? = nil) async {
        await run {
            let r = try await self.client.call(EngineRequest(cmd: "login", username: username, password: password, hvToken: hvToken, hvType: hvType, appVersion: appVersion))
            if let hv = r.humanVerification {
                self.humanVerification = hv
                return
            }
            self.humanVerification = nil
            self.needs2FA = r.needs2FA ?? false
            if let s = r.status { self.status = s }
            if !self.needs2FA { await self.loadAll() }
        }
    }

    func submit2FA(code: String) async {
        await run {
            let r = try await self.client.call(EngineRequest(cmd: "submit2fa", code: code))
            self.needs2FA = false
            if let s = r.status { self.status = s }
            await self.loadAll()
        }
    }

    func signOut() async {
        await run {
            let r = try await self.client.call(EngineRequest(cmd: "logout"))
            if let s = r.status { self.status = s }
            self.servers = []
        }
    }

    func connect() async {
        await run {
            try await self.client.connect()
            await self.refreshStatus()
        }
    }

    func disconnect() async {
        await run {
            try await self.client.disconnect()
            await self.refreshStatus()
        }
    }

    func save(_ new: Settings) async {
        await run {
            let r = try await self.client.call(EngineRequest(cmd: "setSettings", settings: new))
            if let s = r.settings { self.settings = s }
            if let s = r.status { self.status = s }
            if r.reconnectNeeded == true, self.status.connected {
                // The extension restarts itself; the daemon reconnects itself.
                await self.refreshStatus()
            }
        }
    }

    func probe(_ selection: Selection) async -> [ProbeLine] {
        var lines: [ProbeLine] = []
        await run {
            let r = try await self.client.call(EngineRequest(cmd: "probe", selection: selection))
            lines = r.probe ?? []
        }
        return lines
    }

    /// The whole configuration as text.
    func exportConfig() async -> String? {
        var out: String?
        await run {
            out = try await self.client.call(EngineRequest(cmd: "exportConfig")).config
        }
        return out
    }

    /// Replaces the configuration with text; returns it as saved.
    func importConfig(_ text: String) async -> String? {
        var out: String?
        await run {
            let r = try await self.client.call(EngineRequest(cmd: "importConfig", config: text))
            if let s = r.settings { self.settings = s }
            if let s = r.status { self.status = s }
            out = r.config
        }
        return out
    }

    /// Fetches only the log lines added since the last call and appends
    /// them, keeping the newest `logLimit`. (It used to fetch all 2,000
    /// lines every time and show them as one block of text, which got
    /// slow to lay out once the log was full.)
    func loadLogs() async {
        guard let r = try? await client.call(EngineRequest(cmd: "logs", since: logNext)) else { return }
        let lines = r.logs ?? []
        guard let next = r.logNext else {
            // An older engine without numbered lines: replace everything.
            logs = lines.enumerated().map { LogLine(id: UInt64($0.offset), text: $0.element) }
            return
        }
        if let prev = logNext, next < prev {
            logs = [] // the engine restarted and numbers began again
        }
        let first = next - UInt64(lines.count)
        if !lines.isEmpty {
            var all = logs
            all.append(contentsOf: lines.enumerated().map { LogLine(id: first + UInt64($0.offset), text: $0.element) })
            if all.count > Self.logLimit { all.removeFirst(all.count - Self.logLimit) }
            logs = all
        }
        logNext = next
    }
}

/// Bytes per second each way.
struct TransferRate: Equatable {
    var down: Double
    var up: Double
}

/// A country in the lists: how many of its servers the plan can use now,
/// out of all of them.
struct LocationInfo: Identifiable, Equatable {
    let code: String
    let available: Int
    let total: Int
    var id: String { code }
    var locked: Bool { available == 0 }
    var countText: String { "\(available)/\(total) servers" }
}

/// One log line; its number is its place among all lines the engine has
/// logged.
struct LogLine: Identifiable, Equatable {
    let id: UInt64
    let text: String
}
