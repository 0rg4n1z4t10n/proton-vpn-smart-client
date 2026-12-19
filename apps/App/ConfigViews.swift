import SwiftUI
import UniformTypeIdentifiers

/// The whole configuration as text: view, edit, import from a file and
/// export to one. Saving checks it first; a typo is an error, not a lost
/// setting.
struct ConfigTextView: View {
    @EnvironmentObject var model: AppModel
    @State private var text = ""
    @State private var loaded = ""
    @State private var importing = false
    @State private var exporting = false
    @State private var note: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextEditor(text: $text)
                .font(.system(.footnote, design: .monospaced))
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .border(Color.secondary.opacity(0.3))
            if let e = model.errorMessage {
                Text(e).font(.footnote).foregroundStyle(.red)
            } else if let note {
                Text(note).font(.footnote).foregroundStyle(.secondary)
            }
            HStack {
                Button("Save") { Task { await save() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(text == loaded || model.busy)
                Button("Revert") { text = loaded; note = nil }
                    .disabled(text == loaded)
                Spacer()
                Button("Import…") { importing = true }
                Button("Export…") { exporting = true }
            }
        }
        .padding()
        .navigationTitle("Configuration")
        .task { await load() }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json, .plainText]) { result in
            guard case .success(let url) = result else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            if let s = try? String(contentsOf: url, encoding: .utf8) {
                text = s
                note = "Imported \(url.lastPathComponent). Save to apply it."
            }
        }
        .fileExporter(isPresented: $exporting, document: ConfigDocument(text: text), contentType: .json, defaultFilename: "SmartVPN.json") { _ in }
    }

    private func load() async {
        if let s = await model.exportConfig() {
            text = s
            loaded = s
        }
    }

    private func save() async {
        if let s = await model.importConfig(text) {
            text = s
            loaded = s
            note = "Saved."
        }
    }
}

struct ConfigDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws {
        text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self)
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

/// Local proxies for other apps (macOS): their connections follow the
/// domain sets and address rules, or one set's server.
struct ProxiesView: View {
    @EnvironmentObject var model: AppModel
    @State private var draft: [ProxyServer] = []

    var body: some View {
        Form {
            Section {
                Text("Apps such as rule-based proxy clients can send traffic here. Names are looked up through SmartVPN, so each connection takes its domain set's server; \"Send through\" pins a proxy to one set instead. Proxies run while SmartVPN is connected. SOCKS5 serves TCP only.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            ForEach($draft) { $p in
                Section(p.id) {
                    Toggle("On", isOn: $p.enabled)
                    Picker("Type", selection: $p.type) {
                        Text("SOCKS5").tag("socks5")
                        Text("HTTP").tag("http")
                    }
                    TextField("Listen address", text: Binding(get: { p.listen ?? "" }, set: { p.listen = $0.isEmpty ? nil : $0 }),
                              prompt: Text(p.type == "http" ? "127.0.0.1:8080" : "127.0.0.1:1080"))
                    TextField("Username", text: Binding(get: { p.username ?? "" }, set: { p.username = $0.isEmpty ? nil : $0 }))
                    SecureField("Password", text: Binding(get: { p.password ?? "" }, set: { p.password = $0.isEmpty ? nil : $0 }))
                    Picker("Send through", selection: Binding(get: { p.via ?? "" }, set: { p.via = $0.isEmpty ? nil : $0 })) {
                        Text("Follow the rules").tag("")
                        Text("Default route").tag("default")
                        ForEach(model.settings.domainSets ?? []) { Text($0.name).tag($0.id) }
                    }
                    if let st = model.status.proxies?.first(where: { $0.id == p.id }) {
                        Text(st.error ?? "Listening on \(st.listen), \(st.connections ?? 0) open")
                            .font(.caption).foregroundStyle(st.error == nil ? Color.secondary : Color.red)
                    }
                    Button("Remove", role: .destructive) { draft.removeAll { $0.id == p.id } }
                }
            }
            Section {
                Button("Add SOCKS5 proxy") { add("socks5") }
                Button("Add HTTP proxy") { add("http") }
                Button("Save") {
                    var s = model.settings
                    s.proxies = draft.isEmpty ? nil : draft
                    Task { await model.save(s) }
                }
                .disabled(draft == (model.settings.proxies ?? []))
                if let e = model.errorMessage { Text(e).foregroundStyle(.red) }
                Text("Listening beyond this Mac (for example 0.0.0.0:1080) needs a username and password.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Proxies")
        .onAppear { draft = model.settings.proxies ?? [] }
    }

    private func add(_ type: String) {
        var n = draft.count + 1
        while draft.contains(where: { $0.id == "\(type)-\(n)" }) { n += 1 }
        let port = 1080 + draft.count
        draft.append(ProxyServer(id: "\(type)-\(n)", type: type, listen: "127.0.0.1:\(type == "http" ? 8080 + draft.count : port)"))
    }
}
