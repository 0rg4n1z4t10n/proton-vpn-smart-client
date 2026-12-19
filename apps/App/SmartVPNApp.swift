import SwiftUI

@main
struct SmartVPNApp: App {
    @StateObject private var model = AppModel()
    #if os(macOS)
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    #endif

    init() {
        // A write to a closed pipe or socket should fail, not end the app:
        // the Go engine exits on SIGPIPE when stderr is a closed pipe.
        signal(SIGPIPE, SIG_IGN)
    }

    var body: some Scene {
        #if os(macOS)
        // The window comes first so it opens at launch; the app shows in the
        // Dock, and closing the window leaves it running in the menu bar.
        Window("SmartVPN", id: "main") {
            MainView()
                .environmentObject(model)
                .frame(minWidth: 420, idealWidth: 480, minHeight: 600, idealHeight: 760)
        }
        .defaultSize(width: 480, height: 760)

        MenuBarExtra {
            MenuContent().environmentObject(model)
        } label: {
            Image(systemName: model.status.connected ? "lock.shield.fill" : "shield")
        }
        .menuBarExtraStyle(.window)
        #else
        WindowGroup {
            MainView().environmentObject(model)
        }
        #endif
    }
}

#if os(macOS)
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// A click on the Dock icon brings the main window back.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag, let w = MainWindow.find() {
            w.makeKeyAndOrderFront(nil)
            return false
        }
        return true
    }
}

enum MainWindow {
    static func find() -> NSWindow? {
        NSApp.windows.first { $0.identifier?.rawValue.hasPrefix("main") == true }
    }
}

/// The menu bar panel: the connection control, quick connect, the
/// countries in the plan, and the way to the full window.
struct MenuContent: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if model.status.signedIn {
                StatusHeader(compact: true)
                Divider()
                Text("Connect To").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                if !model.serversLoaded {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Loading countries…").foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                } else {
                    let rows = model.locations.filter { !$0.locked }
                    // A scroll view in a menu bar panel takes no height of its
                    // own, which left this list empty: give it the rows'.
                    ScrollView {
                        VStack(spacing: 0) {
                            let t = model.serverTotals
                            LocationRow(code: nil, countText: "\(t.available)/\(t.total) servers", locked: false)
                            ForEach(rows) { c in
                                Divider()
                                LocationRow(code: c.code, countText: c.countText, locked: false)
                            }
                        }
                    }
                    .frame(height: min(CGFloat(rows.count + 1) * 52, 300))
                }
            } else {
                Text("Sign in to Proton in the SmartVPN window.")
                    .foregroundStyle(.secondary)
            }
            Divider()
            HStack {
                Button("Open SmartVPN") { showWindow() }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }
        }
        .padding()
        .frame(width: 340)
        .onAppear { model.startPolling() }
    }

    private func showWindow() {
        if let w = MainWindow.find() {
            w.makeKeyAndOrderFront(nil)
        } else {
            openWindow(id: "main")
        }
        NSApp.activate(ignoringOtherApps: true)
    }
}
#endif
