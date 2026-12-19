import SwiftUI

/// Protocol, transport, port and the default route's server.
struct ConnectionSettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var draft = Settings()
    @State private var portText = ""

    var body: some View {
        Form {
            Section("Protocol") {
                Picker("Protocol", selection: $draft.proto) {
                    ForEach(VPNProtocol.allCases) { Text($0.label).tag($0.rawValue) }
                }
                .onChange(of: draft.proto) { _ in
                    if !Transport.choices(for: draft.proto).contains(draft.transport) { draft.transport = .udp }
                }
                Text(draft.proto == VPNProtocol.openVPN.rawValue
                     ? "OpenVPN is slower than WireGuard but gets through some networks that block it. Probes use OpenVPN too."
                     : "WireGuard is the fastest. Use TCP or Stealth on networks that block it.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Transport") {
                Picker("Transport", selection: $draft.transport) {
                    ForEach(Transport.choices(for: draft.proto)) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented)
                TextField("Port (blank for Proton's default)", text: $portText)
                Toggle("Carry IPv6 Instead of Blocking It", isOn: Binding(get: { draft.allowIPv6 ?? false }, set: { draft.allowIPv6 = $0 }))
                Picker("NetShield", selection: Binding(get: { draft.netShieldLevel ?? 0 }, set: { draft.netShieldLevel = $0 })) {
                    Text("Off").tag(0)
                    Text("Block malware").tag(1)
                    Text("Block malware, ads and trackers").tag(2)
                }
            }
            Section("Proton Features") {
                Toggle("VPN Accelerator", isOn: Binding(get: { draft.vpnAccelerator ?? true }, set: { draft.vpnAccelerator = $0 }))
                Text("Proton's speed-up for distant servers and busy networks. On by default.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Port Forwarding (NAT-PMP)", isOn: Binding(get: { draft.portForwarding ?? false }, set: { draft.portForwarding = $0 }))
                Text(model.status.plan == "free"
                     ? "Needs a paid Proton plan; your plan is free, so Proton won't forward a port."
                     : "Opens a port on the VPN server for this device, shown on the home screen. The default route then uses P2P servers only.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Everything Else Goes To") {
                SelectionEditor(selection: $draft.defaultSelection,
                                directNote: "Only your domain sets use the VPN. Everything else goes straight to your network, and only the sets' names are looked up through the tunnel.")
            }
            Section {
                Button("Save") {
                    draft.port = Int(portText.trimmingCharacters(in: .whitespaces))
                    Task { await model.save(draft) }
                }
                .disabled(draft == model.settings && portText == (model.settings.port.map(String.init) ?? ""))
                if let e = model.errorMessage { Text(e).foregroundStyle(.red) }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Protocol and Servers")
        .onAppear {
            draft = model.settings
            portText = model.settings.port.map(String.init) ?? ""
            if model.servers.isEmpty { Task { await model.loadServers(refresh: false) } }
        }
    }
}

/// Chooses a server: manually, by Proton's score, or by probe.
struct SelectionEditor: View {
    @EnvironmentObject var model: AppModel
    @Binding var selection: Selection
    @State private var results: [ProbeLine] = []
    @State private var probing = false

    var body: some View {
        Picker("Choose", selection: $selection.mode) {
            ForEach(SelectionMode.allCases.filter { $0 != .direct || allowDirect }) { Text($0.label).tag($0) }
        }
        if selection.mode == .direct {
            Text(directNote).font(.caption).foregroundStyle(.secondary)
        } else {
            serverPickers
        }
    }

    /// Whether "No VPN" is offered (the default route and domain sets both allow it).
    var allowDirect = true
    var directNote = "This traffic goes straight to your network, outside the VPN."

    @ViewBuilder private var serverPickers: some View {
        Picker("Country", selection: Binding(get: { selection.country ?? "" }, set: { selection.country = $0.isEmpty ? nil : $0; selection.city = nil; selection.server = nil })) {
            Text("Choose…").tag("")
            ForEach(model.countries, id: \.self) { c in
                Text("\(Countries.flag(c)) \(Countries.name(c))").tag(c)
            }
        }
        if let country = selection.country {
            if selection.mode == .manual {
                Picker("Server", selection: Binding(get: { selection.server ?? "" }, set: { selection.server = $0.isEmpty ? nil : $0 })) {
                    Text("Choose…").tag("")
                    ForEach(model.servers(in: country)) { s in
                        Text("\(s.name)\(s.city.map { " · \($0)" } ?? "") · \(s.load)% load").tag(s.name)
                    }
                }
            } else {
                Picker("City", selection: Binding(get: { selection.city ?? "" }, set: { selection.city = $0.isEmpty ? nil : $0 })) {
                    Text("Any").tag("")
                    ForEach(model.cities(in: country), id: \.self) { Text($0).tag($0) }
                }
            }
        }
        Toggle("Secure Core Servers", isOn: Binding(get: { selection.secureCore ?? false }, set: { selection.secureCore = $0 ? true : nil }))
        if selection.mode == .probe {
            ProbeEditor(probe: Binding(get: { selection.probe ?? ProbeSpec() }, set: { selection.probe = $0 }))
            Button(probing ? "Probing…" : "Run probe now") {
                probing = true
                Task {
                    results = await model.probe(selection)
                    probing = false
                }
            }
            .disabled(probing || selection.country == nil || (selection.probe?.url ?? "").isEmpty)
            ForEach(results) { r in
                HStack {
                    Image(systemName: r.ok ? "checkmark.circle.fill" : "xmark.circle")
                        .foregroundStyle(r.ok ? .green : .red)
                    Text(r.server)
                    Spacer()
                    if r.ok, let ms = r.latencyMs {
                        Text(String(format: "%.0f ms", ms)).monospacedDigit()
                    } else {
                        Text(r.error ?? (r.status.map { "HTTP \($0)" } ?? "")).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
            }
        }
    }
}

/// The HTTP request used to rank servers, and how often to re-run it.
struct ProbeEditor: View {
    @Binding var probe: ProbeSpec

    var body: some View {
        TextField("Probe URL (https://…)", text: $probe.url)
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
            #endif
        Picker("Method", selection: Binding(get: { probe.method ?? "GET" }, set: { probe.method = $0 })) {
            ForEach(["GET", "HEAD", "POST"], id: \.self) { Text($0).tag($0) }
        }
        TextField("Accepted status codes (blank: 200–399)", text: Binding(
            get: { (probe.expectStatus ?? []).map(String.init).joined(separator: ", ") },
            set: { probe.expectStatus = $0.split(whereSeparator: { $0 == "," || $0 == " " }).compactMap { Int($0) }.nilIfEmpty }))
        TextField("Response must contain (optional)", text: Binding(get: { probe.bodyContains ?? "" }, set: { probe.bodyContains = $0.isEmpty ? nil : $0 }))
        Stepper("Probe \(probe.samplePercent ?? 50)% of servers", value: Binding(get: { probe.samplePercent ?? 50 }, set: { probe.samplePercent = $0 }), in: 1...100, step: 5)
        Stepper("Re-probe every \(intervalLabel)", value: Binding(get: { probe.intervalMinutes ?? 0 }, set: { probe.intervalMinutes = $0 == 0 ? nil : $0 }), in: 0...1440, step: 5)
        Stepper("Switch when \(probe.switchMarginPercent ?? 20)% faster", value: Binding(get: { probe.switchMarginPercent ?? 20 }, set: { probe.switchMarginPercent = $0 }), in: 5...90, step: 5)
        Stepper("Timeout \(probe.timeoutSeconds ?? 10) s", value: Binding(get: { probe.timeoutSeconds ?? 10 }, set: { probe.timeoutSeconds = $0 }), in: 3...60)
    }

    private var intervalLabel: String {
        let m = probe.intervalMinutes ?? 0
        return m == 0 ? "never (only when connecting)" : "\(m) min"
    }
}

extension Array {
    var nilIfEmpty: [Element]? { isEmpty ? nil : self }
}

/// Domain sets, each routed to its own server.
struct DomainSetsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            Section {
                ForEach(model.settings.domainSets ?? []) { set in
                    NavigationLink {
                        DomainSetEditor(original: set)
                    } label: {
                        VStack(alignment: .leading) {
                            Text(set.name).font(.headline)
                            Text(set.domains.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                }
                NavigationLink("Add a domain set") {
                    DomainSetEditor(original: DomainSet(id: UUID().uuidString, name: "", domains: [], selection: Selection(mode: .probe, country: nil, probe: ProbeSpec()), enabled: true))
                }
            } footer: {
                Text("Names in a set, and their subdomains, resolve through the set's server, and connections to the addresses they resolve to go out there too. Everything else uses the default route. Apps that use their own encrypted DNS bypass this.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Domain Sets")
    }
}

struct DomainSetEditor: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let original: DomainSet
    @State private var draft: DomainSet
    @State private var domainsText: String
    @State private var cidrsText: String

    init(original: DomainSet) {
        self.original = original
        _draft = State(initialValue: original)
        _domainsText = State(initialValue: original.domains.joined(separator: "\n"))
        _cidrsText = State(initialValue: (original.cidrs ?? []).joined(separator: "\n"))
    }

    private var isNew: Bool { !(model.settings.domainSets ?? []).contains { $0.id == original.id } }

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $draft.name)
                Toggle("On", isOn: $draft.enabled)
            }
            Section("Address Rules, One per Line") {
                TextEditor(text: $cidrsText)
                    .frame(minHeight: 50)
                Text("IP addresses or ranges such as 203.0.113.0/24. Traffic to them follows this set whatever name it came from.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Domains, One per Line") {
                TextEditor(text: $domainsText)
                    .frame(minHeight: 100)
                    .font(.system(.body, design: .monospaced))
            }
            Section("Route Through") {
                SelectionEditor(selection: $draft.selection)
            }
            Section {
                Button("Save") { save() }
                    .disabled(draft.name.isEmpty || (domains.isEmpty && cidrs.isEmpty))
                if !isNew {
                    Button("Delete", role: .destructive) { delete() }
                }
                if let e = model.errorMessage { Text(e).foregroundStyle(.red) }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(isNew ? "New Domain Set" : draft.name)
    }

    private var cidrs: [String] {
        cidrsText.split(whereSeparator: { $0.isNewline || $0 == "," || $0 == " " }).map(String.init).filter { !$0.isEmpty }
    }

    private var domains: [String] {
        domainsText.split(whereSeparator: { $0.isNewline || $0 == "," || $0 == " " }).map { String($0).lowercased() }.filter { !$0.isEmpty }
    }

    private func save() {
        draft.domains = domains
        draft.cidrs = cidrs.isEmpty ? nil : cidrs
        var s = model.settings
        var sets = s.domainSets ?? []
        if let i = sets.firstIndex(where: { $0.id == draft.id }) {
            sets[i] = draft
        } else {
            sets.append(draft)
        }
        s.domainSets = sets
        Task {
            await model.save(s)
            if model.errorMessage == nil { dismiss() }
        }
    }

    private func delete() {
        var s = model.settings
        s.domainSets = (s.domainSets ?? []).filter { $0.id != original.id }
        Task {
            await model.save(s)
            if model.errorMessage == nil { dismiss() }
        }
    }
}
