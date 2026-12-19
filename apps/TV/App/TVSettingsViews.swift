import SwiftUI

// The same settings as the macOS and iOS app, laid out for the Siri Remote:
// steppers and multi-line text boxes don't exist on tvOS, so numbers are
// picked from lists and domains are added one at a time.

/// Picks a whole number from a list, keeping the current value even when
/// it isn't one of the choices.
struct TVNumberPicker: View {
    let title: String
    @Binding var value: Int
    let choices: [Int]
    let label: (Int) -> String

    var body: some View {
        Picker(title, selection: $value) {
            ForEach(options, id: \.self) { Text(label($0)).tag($0) }
        }
        .pickerStyle(.navigationLink)
    }

    private var options: [Int] {
        choices.contains(value) ? choices : (choices + [value]).sorted()
    }
}

/// Protocol, transport, port and the default route's server.
struct TVConnectionSettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var draft = Settings()
    @State private var portText = ""

    var body: some View {
        Form {
            Section("Protocol") {
                Picker("Protocol", selection: $draft.proto) {
                    ForEach(VPNProtocol.allCases) { Text($0.label).tag($0.rawValue) }
                }
                .pickerStyle(.navigationLink)
                .onChange(of: draft.proto) { _, proto in
                    // OpenVPN has no Stealth mode.
                    if !Transport.choices(for: proto).contains(draft.transport) { draft.transport = .udp }
                }
                Text(draft.proto == VPNProtocol.openVPN.rawValue
                     ? "OpenVPN is slower than WireGuard but gets through some networks that block it. Probes use OpenVPN too."
                     : "WireGuard is the fastest. Use TCP or Stealth on networks that block it.")
                    .font(.callout).foregroundStyle(.secondary)
                    .focusable()
                Picker("Transport", selection: $draft.transport) {
                    ForEach(Transport.choices(for: draft.proto)) { Text($0.label).tag($0) }
                }
                .pickerStyle(.navigationLink)
                TextField("Port (blank for Proton's default)", text: $portText)
                    .keyboardType(.numberPad)
                Toggle("Carry IPv6 Instead of Blocking It", isOn: Binding(get: { draft.allowIPv6 ?? false }, set: { draft.allowIPv6 = $0 }))
                Picker("NetShield", selection: Binding(get: { draft.netShieldLevel ?? 0 }, set: { draft.netShieldLevel = $0 })) {
                    Text("Off").tag(0)
                    Text("Block malware").tag(1)
                    Text("Block malware, ads and trackers").tag(2)
                }
                .pickerStyle(.navigationLink)
            }
            Section("Proton Features") {
                Toggle("VPN Accelerator", isOn: Binding(get: { draft.vpnAccelerator ?? true }, set: { draft.vpnAccelerator = $0 }))
                Toggle("Port Forwarding (NAT-PMP)", isOn: Binding(get: { draft.portForwarding ?? false }, set: { draft.portForwarding = $0 }))
                Text(model.status.plan == "free"
                     ? "VPN Accelerator is Proton's speed-up for distant servers and busy networks. Port forwarding needs a paid Proton plan; your plan is free, so Proton won't forward a port."
                     : "VPN Accelerator is Proton's speed-up for distant servers and busy networks. Port forwarding opens a port on the VPN server for this Apple TV, shown on the home screen; the default route then uses P2P servers only.")
                    .font(.callout).foregroundStyle(.secondary)
                    .focusable()
            }
            Section("Everything Else Goes To") {
                TVSelectionEditor(selection: $draft.defaultSelection,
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
        .navigationTitle("Protocol and Servers")
        .onAppear {
            draft = model.settings
            portText = model.settings.port.map(String.init) ?? ""
            if model.servers.isEmpty { Task { await model.loadServers(refresh: false) } }
        }
    }
}

/// Chooses a server: manually, by Proton's score, or by probe.
struct TVSelectionEditor: View {
    @EnvironmentObject var model: AppModel
    @Binding var selection: Selection
    @State private var results: [ProbeLine] = []
    @State private var probing = false
    /// What "No VPN" means where this editor is used.
    var directNote = "This traffic goes straight to your network, outside the VPN."

    var body: some View {
        Picker("Choose", selection: $selection.mode) {
            ForEach(SelectionMode.allCases) { Text($0.label).tag($0) }
        }
        .pickerStyle(.navigationLink)
        if selection.mode == .direct {
            Text(directNote).font(.callout).foregroundStyle(.secondary).focusable()
        } else {
            serverPickers
        }
    }

    @ViewBuilder private var serverPickers: some View {
        Picker("Country", selection: Binding(get: { selection.country ?? "" }, set: { selection.country = $0.isEmpty ? nil : $0; selection.city = nil; selection.server = nil })) {
            Text("Choose…").tag("")
            ForEach(model.countries, id: \.self) { c in
                Text("\(Countries.flag(c)) \(Countries.name(c))").tag(c)
            }
        }
        .pickerStyle(.navigationLink)
        if let country = selection.country {
            if selection.mode == .manual {
                Picker("Server", selection: Binding(get: { selection.server ?? "" }, set: { selection.server = $0.isEmpty ? nil : $0 })) {
                    Text("Choose…").tag("")
                    ForEach(model.servers(in: country)) { s in
                        Text("\(s.name)\(s.city.map { " · \($0)" } ?? "") · \(s.load)% load").tag(s.name)
                    }
                }
                .pickerStyle(.navigationLink)
            } else {
                Picker("City", selection: Binding(get: { selection.city ?? "" }, set: { selection.city = $0.isEmpty ? nil : $0 })) {
                    Text("Any").tag("")
                    ForEach(model.cities(in: country), id: \.self) { Text($0).tag($0) }
                }
                .pickerStyle(.navigationLink)
            }
        }
        Toggle("Secure Core Servers", isOn: Binding(get: { selection.secureCore ?? false }, set: { selection.secureCore = $0 ? true : nil }))
        if selection.mode == .probe {
            TVProbeEditor(probe: Binding(get: { selection.probe ?? ProbeSpec() }, set: { selection.probe = $0 }))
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
                .focusable()
            }
        }
    }
}

/// The HTTP request used to rank servers, and how often to re-run it.
struct TVProbeEditor: View {
    @Binding var probe: ProbeSpec

    var body: some View {
        TextField("Probe URL (https://…)", text: $probe.url)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .keyboardType(.URL)
        Picker("Method", selection: Binding(get: { probe.method ?? "GET" }, set: { probe.method = $0 })) {
            ForEach(["GET", "HEAD", "POST"], id: \.self) { Text($0).tag($0) }
        }
        .pickerStyle(.navigationLink)
        TextField("Accepted status codes (blank: 200–399)", text: Binding(
            get: { (probe.expectStatus ?? []).map(String.init).joined(separator: ", ") },
            set: { v in
                let codes = v.split(whereSeparator: { $0 == "," || $0 == " " }).compactMap { Int($0) }
                probe.expectStatus = codes.isEmpty ? nil : codes
            }))
            .keyboardType(.numbersAndPunctuation)
        TextField("Response must contain (optional)", text: Binding(get: { probe.bodyContains ?? "" }, set: { probe.bodyContains = $0.isEmpty ? nil : $0 }))
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
        TVNumberPicker(title: "Servers to probe", value: Binding(get: { probe.samplePercent ?? 50 }, set: { probe.samplePercent = $0 }),
                       choices: [10, 20, 25, 30, 40, 50, 60, 70, 75, 80, 90, 100]) { "\($0)%" }
        TVNumberPicker(title: "Re-probe", value: Binding(get: { probe.intervalMinutes ?? 0 }, set: { probe.intervalMinutes = $0 == 0 ? nil : $0 }),
                       choices: [0, 5, 10, 15, 30, 60, 120, 240, 360, 720, 1440]) { m in
            m == 0 ? "Only when connecting" : (m < 60 ? "Every \(m) min" : "Every \(m / 60) h")
        }
        TVNumberPicker(title: "Switch when faster by", value: Binding(get: { probe.switchMarginPercent ?? 20 }, set: { probe.switchMarginPercent = $0 }),
                       choices: Array(stride(from: 5, through: 90, by: 5))) { "\($0)%" }
        TVNumberPicker(title: "Timeout", value: Binding(get: { probe.timeoutSeconds ?? 10 }, set: { probe.timeoutSeconds = $0 }),
                       choices: [3, 5, 10, 15, 20, 30, 45, 60]) { "\($0) s" }
    }
}

// MARK: - Domain sets

struct TVDomainSetsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            Section {
                ForEach(model.settings.domainSets ?? []) { set in
                    NavigationLink {
                        TVDomainSetEditor(original: set)
                    } label: {
                        VStack(alignment: .leading) {
                            Text(set.name + (set.enabled ? "" : " (off)")).font(.headline)
                            Text(set.domains.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                }
                NavigationLink("Add a domain set") {
                    TVDomainSetEditor(original: DomainSet(id: UUID().uuidString, name: "", domains: [],
                                                          selection: Selection(mode: .probe, country: nil, probe: ProbeSpec()), enabled: true))
                }
            } footer: {
                Text("Names in a set, and their subdomains, resolve through the set's server, or outside the VPN when the set is set to No VPN, and connections to the addresses they resolve to go the same way. Everything else uses the default route. Apps that use their own encrypted DNS bypass this.")
            }
        }
        .navigationTitle("Domain Sets")
    }
}

struct TVDomainSetEditor: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let original: DomainSet
    @State private var draft: DomainSet
    @State private var newDomain = ""
    @State private var newCIDR = ""
    @State private var removing: String?
    @State private var removingCIDR: String?

    init(original: DomainSet) {
        self.original = original
        _draft = State(initialValue: original)
    }

    private var isNew: Bool { !(model.settings.domainSets ?? []).contains { $0.id == original.id } }

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $draft.name)
                Toggle("On", isOn: $draft.enabled)
            }
            Section("Domains") {
                ForEach(draft.domains, id: \.self) { d in
                    Button(d) { removing = d }
                }
                TextField("Add a domain, like example.com", text: $newDomain)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .onSubmit(addDomains)
            }
            Section {
                ForEach(draft.cidrs ?? [], id: \.self) { c in
                    Button(c) { removingCIDR = c }
                }
                TextField("Add an address or range, like 203.0.113.0/24", text: $newCIDR)
                    .autocorrectionDisabled()
                    .keyboardType(.numbersAndPunctuation)
                    .onSubmit(addCIDRs)
            } header: {
                Text("Address rules")
            } footer: {
                Text("Traffic to these addresses follows this set whatever name it came from.")
            }
            Section("Route Through") {
                TVSelectionEditor(selection: $draft.selection)
            }
            Section {
                Button("Save") { save() }
                    .disabled(draft.name.isEmpty || (draft.domains.isEmpty && (draft.cidrs ?? []).isEmpty && newDomain.isEmpty && newCIDR.isEmpty))
                if !isNew {
                    Button("Delete This Set", role: .destructive) { delete() }
                }
                if let e = model.errorMessage { Text(e).foregroundStyle(.red) }
            }
        }
        .navigationTitle(isNew ? "New Domain Set" : draft.name)
        .confirmationDialog("Remove \(removing ?? "")?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            Button("Remove", role: .destructive) {
                if let r = removing { draft.domains.removeAll { $0 == r } }
                removing = nil
            }
        }
        .confirmationDialog("Remove \(removingCIDR ?? "")?", isPresented: Binding(get: { removingCIDR != nil }, set: { if !$0 { removingCIDR = nil } })) {
            Button("Remove", role: .destructive) {
                if let r = removingCIDR {
                    let left = (draft.cidrs ?? []).filter { $0 != r }
                    draft.cidrs = left.isEmpty ? nil : left
                }
                removingCIDR = nil
            }
        }
    }

    /// Adds what was typed; several names separated by spaces or commas work too.
    private func addDomains() {
        let names = newDomain.split(whereSeparator: { $0 == "," || $0 == " " || $0.isNewline })
            .map { String($0).lowercased() }
            .filter { !$0.isEmpty && !draft.domains.contains($0) }
        draft.domains.append(contentsOf: names)
        newDomain = ""
    }

    /// Adds the typed addresses or ranges; the engine checks them on save.
    private func addCIDRs() {
        let items = newCIDR.split(whereSeparator: { $0 == "," || $0 == " " || $0.isNewline })
            .map(String.init)
            .filter { !$0.isEmpty && !(draft.cidrs ?? []).contains($0) }
        if !items.isEmpty { draft.cidrs = (draft.cidrs ?? []) + items }
        newCIDR = ""
    }

    private func save() {
        addDomains()
        addCIDRs()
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
