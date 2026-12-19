import SwiftUI
import WebKit

struct SignInView: View {
    @EnvironmentObject var model: AppModel
    @State private var username = ""
    @State private var password = ""
    @State private var code = ""
    @State private var appVersion = ""
    @State private var showAdvanced = false

    var body: some View {
        Form {
            if model.needs2FA {
                Section("Two-factor code") {
                    TextField("6-digit code", text: $code)
                        .textContentType(.oneTimeCode)
                    Button("Verify") {
                        Task { await model.submit2FA(code: code); code = "" }
                    }
                    .disabled(code.count < 6 || model.busy)
                }
            } else {
                Section {
                    TextField("Proton username or email", text: $username)
                        .textContentType(.username)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        #endif
                    SecureField("Password", text: $password)
                        .textContentType(.password)
                    Button("Sign in") {
                        Task { await model.signIn(username: username, password: password, appVersion: appVersion) }
                    }
                    .disabled(username.isEmpty || password.isEmpty || model.busy)
                } footer: {
                    Text("Your password goes straight to Proton's sign-in check and is never saved.")
                }
                Section {
                    DisclosureGroup("Advanced", isExpanded: $showAdvanced) {
                        TextField("App identity sent to Proton", text: $appVersion, prompt: Text(model.status.defaultAppVersion ?? "Other"))
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            #endif
                        Text("Proton checks which app is signing in. SmartVPN sends the identity of Proton's own app for this device. Leave this empty to keep it, or type another one if Proton says the version is too old. It is kept for later requests.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if model.busy { ProgressView() }
            if let e = model.errorMessage {
                Text(e).foregroundStyle(.red)
            }
        }
        .formStyle(.grouped)
        .sheet(item: Binding(get: { model.humanVerification.map { HVItem(hv: $0) } }, set: { if $0 == nil { model.humanVerification = nil } })) { item in
            VerificationSheet(hv: item.hv) { token, type in
                model.humanVerification = nil
                Task { await model.signIn(username: username, password: password, hvToken: token, hvType: type, appVersion: appVersion) }
            }
        }
        .onChange(of: model.status.signedIn) { signedIn in
            if signedIn { password = "" }
        }
        .onAppear {
            if let v = model.status.appVersion, v != model.status.defaultAppVersion { appVersion = v; showAdvanced = true }
        }
    }
}

private struct HVItem: Identifiable {
    let hv: HumanVerification
    var id: String { hv.token }
}

/// Shows Proton's human verification page and returns the token it posts.
struct VerificationSheet: View {
    let hv: HumanVerification
    let done: (String, String) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Confirm you're human").font(.headline)
                Spacer()
                Button("Cancel") { dismiss() }
            }
            .padding()
            VerificationWebView(url: URL(string: hv.url)!, done: done)
        }
        .frame(minWidth: 420, minHeight: 560)
    }
}

final class VerificationCoordinator: NSObject, WKScriptMessageHandler {
    let done: (String, String) -> Void
    init(done: @escaping (String, String) -> Void) { self.done = done }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let s = message.body as? String, let data = s.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        let payload = (obj["payload"] as? [String: Any]) ?? obj
        guard let token = payload["token"] as? String, !token.isEmpty else { return }
        let type = (payload["type"] as? String) ?? "captcha"
        DispatchQueue.main.async { self.done(token, type) }
    }

    static func webView(url: URL, coordinator: VerificationCoordinator) -> WKWebView {
        let cfg = WKWebViewConfiguration()
        let js = """
        window.addEventListener('message', function (e) {
          try { window.webkit.messageHandlers.hv.postMessage(typeof e.data === 'string' ? e.data : JSON.stringify(e.data)); } catch (x) {}
        });
        """
        cfg.userContentController.addUserScript(WKUserScript(source: js, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        cfg.userContentController.add(coordinator, name: "hv")
        let v = WKWebView(frame: .zero, configuration: cfg)
        v.load(URLRequest(url: url))
        return v
    }
}

#if os(macOS)
struct VerificationWebView: NSViewRepresentable {
    let url: URL
    let done: (String, String) -> Void
    func makeCoordinator() -> VerificationCoordinator { VerificationCoordinator(done: done) }
    func makeNSView(context: Context) -> WKWebView { VerificationCoordinator.webView(url: url, coordinator: context.coordinator) }
    func updateNSView(_ v: WKWebView, context: Context) {}
}
#else
struct VerificationWebView: UIViewRepresentable {
    let url: URL
    let done: (String, String) -> Void
    func makeCoordinator() -> VerificationCoordinator { VerificationCoordinator(done: done) }
    func makeUIView(context: Context) -> WKWebView { VerificationCoordinator.webView(url: url, coordinator: context.coordinator) }
    func updateUIView(_ v: WKWebView, context: Context) {}
}
#endif
