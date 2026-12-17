import SwiftUI

@main
struct SmartVPNApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        #if os(macOS)
        MenuBarExtra {
            MenuContent().environmentObject(model)
        } label: {
            Image(systemName: model.status.connected ? "lock.shield.fill" : "shield")
        }
        .menuBarExtraStyle(.window)

        Window("SmartVPN", id: "main") {
            MainView()
                .environmentObject(model)
                .frame(minWidth: 560, minHeight: 600)
        }
        #else
        WindowGroup {
            MainView().environmentObject(model)
        }
        #endif
    }
}

#if os(macOS)
struct MenuContent: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ConnectionHeader()
            Divider()
            Button("Open SmartVPN…") {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }
            Button("Quit") { NSApp.terminate(nil) }
        }
        .padding()
        .frame(width: 320)
        .onAppear { model.startPolling() }
    }
}
#endif
