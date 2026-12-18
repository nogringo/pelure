import SwiftUI

/// What macOS asks the first time Pelure is turned on.
struct SetupSteps: View {
    let phase: TunnelModel.Phase
    let step: TunnelModel.SetupStep

    // Apple documents no link that opens the list of network extensions itself.
    private static let extensionSettings = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!

    private var started: Bool { phase != .off && phase != .stopping }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("The first time, macOS asks for your permission.")
                .font(.callout)
                .foregroundStyle(.secondary)
            row(
                .extensions, number: 1, "Allow the extensions",
                "In System Settings > General > Login Items & Extensions > Network Extensions, turn on the two Pelure extensions."
            ) {
                if phase == .needsApproval {
                    Button("Open System Settings") { NSWorkspace.shared.open(Self.extensionSettings) }
                        .padding(.top, 4)
                }
            }
            row(
                .configurations, number: 2, "Allow the network configurations",
                "macOS asks a few times whether Pelure may filter and route your connections. Click Allow each time."
            ) {}
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 18)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func row(
        _ rowStep: TunnelModel.SetupStep, number: Int, _ title: LocalizedStringKey, _ detail: LocalizedStringKey,
        @ViewBuilder action: () -> some View
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            marker(rowStep, number: number).frame(width: 20)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium)
                Text(detail)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                action()
            }
        }
    }

    @ViewBuilder private func marker(_ rowStep: TunnelModel.SetupStep, number: Int) -> some View {
        if started, rowStep < step {
            Image(systemName: "checkmark.circle.fill").imageScale(.large).foregroundStyle(.purple)
        } else if started, rowStep == step {
            ProgressView().controlSize(.small)
        } else {
            Image(systemName: "\(number).circle").imageScale(.large).foregroundStyle(.secondary)
        }
    }
}
