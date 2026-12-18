import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @Environment(TunnelModel.self) private var model
    @State private var picking = false

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            appList
            Divider()
            footer
        }
        .frame(width: 380, height: 600)
        .fileImporter(isPresented: $picking, allowedContentTypes: [.applicationBundle], allowsMultipleSelection: true) {
            if case let .success(urls) = $0 { Task { await model.add(urls) } }
        }
        .fileDialogDefaultDirectory(URL(filePath: "/Applications"))
        .dropDestination(for: URL.self) { urls, _ in
            Task { await model.add(urls) }
            return true
        }
    }

    private var header: some View {
        VStack(spacing: 14) {
            Button { Task { await model.toggle() } } label: { OnionRings(phase: model.phase) }
                .buttonStyle(.plain)
                .disabled(model.phase == .stopping || (model.phase == .off && !model.canTurnOn))
                .accessibilityLabel(model.phase == .off ? "Turn Tor on" : "Turn Tor off")
            Text(model.phase.title).font(.title3.weight(.semibold))
            Text(model.error ?? detail)
                .font(.callout)
                .foregroundStyle(model.error == nil ? AnyShapeStyle(.secondary) : AnyShapeStyle(.red))
                .multilineTextAlignment(.center)
                .lineLimit(3)
                .frame(height: 50, alignment: .top)
            Picker("Apps routed through Tor", selection: Binding { model.mode } set: { mode in Task { await model.setMode(mode) } }) {
                Text("All apps").tag(RoutingPolicy.Mode.allApps)
                Text("Only chosen apps").tag(RoutingPolicy.Mode.chosenApps)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
        }
        .padding(.horizontal, 24)
        .padding(.top, 24)
        .padding(.bottom, 14)
    }

    private var detail: String {
        switch model.phase {
        case .off where !model.canTurnOn: String(localized: "Add an app to get started.")
        case .off where model.mode == .allApps:
            String(localized: "Click the onion to route all your apps through Tor. For now, they connect directly.")
        case .off: String(localized: "Click the onion to route these apps through Tor. For now, they connect directly.")
        case .needsApproval: String(localized: "Allow the Pelure extensions in System Settings > General > Login Items & Extensions.")
        case let .connecting(progress): String(localized: "\(Int(progress * 100))%. Apps are waiting for Tor.")
        case .connected where !model.canTurnOn:
            String(localized: "Add an app to switch. Until then, All apps mode stays active.")
        case .connected: String(localized: "Relaunch apps that were already open: their old connections stay direct.")
        case .blocked: String(localized: "Tor stopped and Pelure is restarting it. Until then, the apps it protects have no Internet access.")
        case .outdated: String(localized: "The previous version is still running. Quit your apps, then click the onion twice to turn Pelure off and on.")
        case .stopping: ""
        }
    }

    /// The steps never hide a list of apps while Pelure is off.
    private var showsSetup: Bool {
        model.needsSetup && (model.phase != .off || model.mode == .allApps && model.excludedApps.isEmpty)
    }

    @ViewBuilder private var appList: some View {
        if showsSetup {
            SetupSteps(phase: model.phase, step: model.setupStep)
        } else {
            apps
        }
    }

    @ViewBuilder private var apps: some View {
        switch model.mode {
        case .allApps:
            let torApps = model.torApps
            if torApps.isEmpty, model.excludedApps.isEmpty {
                emptyState("All apps", "To let an app connect directly, drag it here or click Exclude an App.")
            } else {
                List {
                    if !torApps.isEmpty { Section("Through Tor") { ForEach(torApps) { torRow($0) } } }
                    if !model.excludedApps.isEmpty { Section("Direct, without Tor") { ForEach(model.excludedApps) { excludedRow($0) } } }
                }
                .listStyle(.inset)
            }
        case .chosenApps:
            if model.chosenApps.isEmpty {
                emptyState("No apps", "Drag an app here, or click Add an App.")
            } else {
                List(model.chosenApps) { torRow($0) }.listStyle(.inset)
            }
        }
    }

    private func emptyState(_ title: LocalizedStringKey, _ description: LocalizedStringKey) -> some View {
        ContentUnavailableView {
            Label(title, systemImage: "app.dashed")
        } description: {
            Text(description)
        }
        .frame(maxHeight: .infinity)
    }

    private func torRow(_ app: AppRule) -> some View {
        row(app, detail: model.phase == .connected ? activity(app) : nil) {
            if model.phase == .connected {
                Button("New circuit", systemImage: "arrow.triangle.2.circlepath") {
                    Task { await model.newCircuit(app) }
                }
                .help("New circuit, and usually a new IP address, for the next connections")
            }
            if model.mode == .allApps {
                Button("Exclude", systemImage: "shield.slash") { Task { await model.exclude(app) } }
                    .help("Let \(app.name) connect directly, without Tor")
            } else {
                Button("Remove", systemImage: "xmark") { Task { await model.remove(app) } }
                    .help("Stop routing \(app.name) through Tor")
            }
        }
    }

    private func excludedRow(_ app: AppRule) -> some View {
        row(app, detail: nil) {
            Button("Remove", systemImage: "xmark") { Task { await model.remove(app) } }
                .help("Route \(app.name) through Tor again")
        }
    }

    private func row(_ app: AppRule, detail: String?, @ViewBuilder buttons: () -> some View) -> some View {
        HStack(spacing: 10) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: app.path))
                .resizable()
                .frame(width: 30, height: 30)
            VStack(alignment: .leading, spacing: 1) {
                Text(app.name)
                if let detail { Text(detail).font(.caption).foregroundStyle(.secondary) }
            }
            Spacer()
            buttons()
        }
        .labelStyle(.iconOnly)
        .buttonStyle(.borderless)
        .padding(.vertical, 3)
    }

    private func activity(_ app: AppRule) -> String {
        switch model.streams[app.path] ?? 0 {
        case 0: String(localized: "No connections")
        case let count: String(localized: "\(count) connections through Tor")
        }
    }

    private var footer: some View {
        HStack {
            Button(model.mode == .allApps ? "Exclude an App" : "Add an App", systemImage: "plus") { picking = true }
            Spacer()
            Text("Prototype, not for high-risk use").font(.caption).foregroundStyle(.secondary)
        }
        .padding(12)
    }
}

private struct OnionRings: View {
    let phase: TunnelModel.Phase
    private let rings = 4

    private var progress: Double {
        switch phase {
        case .connected: 1
        case let .connecting(value): value
        default: 0
        }
    }

    var body: some View {
        ZStack {
            ForEach(0..<rings, id: \.self) { ring in
                let lit = progress * Double(rings) > Double(ring)
                Circle()
                    .stroke(lit ? Color.purple : Color.secondary.opacity(0.3), lineWidth: 5)
                    .frame(width: 34 + CGFloat(ring) * 26)
            }
            Circle().fill(progress > 0 ? Color.purple : Color.secondary.opacity(0.3)).frame(width: 14)
        }
        .frame(width: 124, height: 124)
        .contentShape(Circle())
        .animation(.easeOut(duration: 0.4), value: progress)
    }
}
