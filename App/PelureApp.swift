import SwiftUI

@main
struct PelureApp: App {
    @NSApplicationDelegateAdaptor private var delegate: AppDelegate
    @State private var model = TunnelModel()

    var body: some Scene {
        // MenuBarLabel opens the window, except when macOS launches Pelure at login.
        Window("Pelure", id: "main") {
            ContentView().environment(model)
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)
        .restorationBehavior(.disabled)

        MenuBarExtra {
            MenuContent().environment(model)
        } label: {
            MenuBarLabel().environment(model)
        }
    }
}

private final class AppDelegate: NSObject, NSApplicationDelegate {
    private(set) static var launchedAtLogin = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        let event = NSAppleEventManager.shared().currentAppleEvent
        Self.launchedAtLogin = event?.eventID == kAEOpenApplication
            && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
    }

    /// Pelure must keep running to restart Tor after a crash.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

private struct MenuBarLabel: View {
    @Environment(TunnelModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Image(systemName: model.phase == .connected ? "circle.circle.fill" : "circle.circle")
            .accessibilityLabel("Pelure, \(model.phase.title)")
            .task {
                if !AppDelegate.launchedAtLogin {
                    openWindow(id: "main")
                    NSApp.activate()
                }
                await model.load()
            }
    }
}

private struct MenuContent: View {
    @Environment(TunnelModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        @Bindable var model = model
        Text(model.phase.title)
        Button(model.phase == .off ? "Activer" : "Désactiver") { Task { await model.toggle() } }
            .disabled(model.phase == .off && model.apps.isEmpty)
        Divider()
        Button("Ouvrir Pelure") {
            openWindow(id: "main")
            NSApp.activate()
        }
        Toggle("Lancer à l’ouverture de session", isOn: $model.opensAtLogin)
        Button("Quitter") { NSApp.terminate(nil) }
    }
}
