import SwiftUI

@main
struct PelureApp: App {
    @State private var model = TunnelModel()

    var body: some Scene {
        Window("Pelure", id: "main") {
            ContentView()
                .environment(model)
                .task { await model.load() }
        }
        .windowResizability(.contentSize)

        MenuBarExtra("Pelure", systemImage: model.phase == .connected ? "circle.circle.fill" : "circle.circle") {
            MenuContent().environment(model)
        }
    }
}

private struct MenuContent: View {
    @Environment(TunnelModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(model.phase.title)
        Button(model.phase == .off ? "Activer" : "Désactiver") { Task { await model.toggle() } }
            .disabled(model.phase == .off && model.apps.isEmpty)
        Divider()
        Button("Ouvrir Pelure") {
            openWindow(id: "main")
            NSApp.activate()
        }
        Button("Quitter") { NSApp.terminate(nil) }
    }
}
