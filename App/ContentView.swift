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
                .accessibilityLabel(model.phase == .off ? "Activer Tor" : "Désactiver Tor")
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
        case .off where model.apps.isEmpty: "Ajoute une app pour commencer."
        case .off: "Clique sur l’oignon pour faire passer ces apps par Tor. Pour l’instant, elles se connectent en direct."
        case .needsApproval: "Autorise les extensions Pelure dans Réglages Système > Général > Ouverture et extensions."
        case let .connecting(progress): "\(Int(progress * 100)) %. Les apps choisies attendent que Tor soit prêt."
        case .connected: "Relance les apps déjà ouvertes : leurs anciennes connexions restent directes."
        case .blocked: "Tor s’est arrêté, Pelure le relance. Les apps choisies n’ont pas accès à Internet en attendant."
        case .stopping: ""
        }
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("Aucune app", systemImage: "app.dashed")
        } description: {
            Text("Glisse une app ici, ou clique sur Ajouter.")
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
                    Button("Nouveau circuit", systemImage: "arrow.triangle.2.circlepath") {
                        Task { await model.newCircuit(app) }
                    }
                    .help("Nouveau circuit, donc en général une nouvelle IP, pour les prochaines connexions")
                }
                Button("Retirer", systemImage: "xmark") { Task { await model.remove(app) } }
                    .help("Ne plus faire passer \(app.name) par Tor")
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .padding(.vertical, 3)
        }
        .listStyle(.inset)
    }

    private func activity(_ app: AppRule) -> String {
        switch model.streams[app.id] ?? 0 {
        case 0: "Aucune connexion"
        case 1: "1 connexion via Tor"
        case let count: "\(count) connexions via Tor"
        }
    }

    private var footer: some View {
        HStack {
            Button("Ajouter", systemImage: "plus") { picking = true }
            Spacer()
            Text("Prototype, pas pour un usage à risque").font(.caption).foregroundStyle(.secondary)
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
