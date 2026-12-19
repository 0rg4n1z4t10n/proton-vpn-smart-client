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
    @Published var logs: [String] = []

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
            if let s = r.status { status = s }
            daemon = r.daemon
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func loadServers(refresh: Bool) async {
        do {
            let r = try await client.call(EngineRequest(cmd: "servers", refresh: refresh))
            servers = r.servers ?? []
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

    func loadLogs() async {
        if let r = try? await client.call(EngineRequest(cmd: "logs")) {
            logs = r.logs ?? []
        }
    }
}
