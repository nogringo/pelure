import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @Environment(TunnelModel.self) private var model
    @State private var picking = false

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            if model.apps.isEmpty { emptyState } else { appList }
            Divider()
            footer
        }
        .frame(width: 380, height: 540)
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
                .disabled(model.phase == .stopping || (model.phase == .off && model.apps.isEmpty))
                .accessibilityLabel(model.phase == .off ? "Turn Tor on" : "Turn Tor off")
            Text(model.phase.title).font(.title3.weight(.semibold))
            Text(model.error ?? detail)
                .font(.callout)
                .foregroundStyle(model.error == nil ? AnyShapeStyle(.secondary) : AnyShapeStyle(.red))
                .multilineTextAlignment(.center)
                .lineLimit(3)
                .frame(height: 50, alignment: .top)
        }
        .padding(.horizontal, 24)
        .padding(.top, 24)
        .padding(.bottom, 6)
    }

    private var detail: String {
        switch model.phase {
        case .off where model.apps.isEmpty: String(localized: "Add an app to get started.")
        case .off: String(localized: "Click the onion to route these apps through Tor. For now, they connect directly.")
        case .needsApproval: String(localized: "Allow the Pelure extensions in System Settings > General > Login Items & Extensions.")
        case let .connecting(progress): String(localized: "\(Int(progress * 100))%. The chosen apps are waiting for Tor.")
        case .connected: String(localized: "Relaunch apps that were already open: their old connections stay direct.")
        case .blocked: String(localized: "Tor stopped and Pelure is restarting it. Until then, the chosen apps have no Internet access.")
        case .stopping: ""
        }
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No apps", systemImage: "app.dashed")
        } description: {
            Text("Drag an app here, or click Add.")
        }
        .frame(maxHeight: .infinity)
    }

    private var appList: some View {
        List(model.apps) { app in
            HStack(spacing: 10) {
                Image(nsImage: NSWorkspace.shared.icon(forFile: app.path))
                    .resizable()
                    .frame(width: 30, height: 30)
                VStack(alignment: .leading, spacing: 1) {
                    Text(app.name)
                    if model.phase == .connected {
                        Text(activity(app)).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if model.phase == .connected {
                    Button("New circuit", systemImage: "arrow.triangle.2.circlepath") {
                        Task { await model.newCircuit(app) }
                    }
                    .help("New circuit, and usually a new IP address, for the next connections")
                }
                Button("Remove", systemImage: "xmark") { Task { await model.remove(app) } }
                    .help("Stop routing \(app.name) through Tor")
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .padding(.vertical, 3)
        }
        .listStyle(.inset)
    }

    private func activity(_ app: AppRule) -> String {
        switch model.streams[app.id] ?? 0 {
        case 0: String(localized: "No connections")
        case let count: String(localized: "\(count) connections through Tor")
        }
    }

    private var footer: some View {
        HStack {
            Button("Add", systemImage: "plus") { picking = true }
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
