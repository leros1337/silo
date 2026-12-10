import SiloCore
import SiloProtocol
import SwiftUI

/// One paired desktop: routes, relay (host, mode, push mode, upstream,
/// notifications yes/no, read-only: the relay is the desktop's choice, §6.4),
/// push grant status and unpair.
struct DesktopDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let desktopID: String
    @State private var confirmUnpair = false

    private var desktop: DesktopRecord? { model.desktops.first { $0.id == desktopID } }

    var body: some View {
        if let d = desktop {
            content(d)
        } else {
            ContentUnavailableView("Desktop removed", systemImage: "desktopcomputer")
        }
    }

    private func content(_ d: DesktopRecord) -> some View {
        let info = model.relayInfo(for: d)
        return List {
            Section("Desktop") {
                LabeledContent("Name", value: d.name)
                if let os = d.os { LabeledContent("OS", value: os) }
                LabeledContent("Fingerprint") { Text(d.fingerprint).font(.callout.monospaced()).textSelection(.enabled) }
                LabeledContent("Paired", value: d.pairedAt.formatted(date: .abbreviated, time: .shortened))
                if !d.isConfirmed { Text("Waiting for confirmation on the computer.").font(.footnote).foregroundStyle(.orange) }
                LabeledContent("ID") { Text(d.id).font(.caption.monospaced()).textSelection(.enabled) }
            }
            if d.isConfirmed {
                Section {
                    DesktopStatusLines(connection: model.connection?.desktops[d.id], activity: model.activity[d.id])
                        .font(.callout)
                } header: {
                    Text("Status")
                } footer: {
                    Text("Direct means this iPhone reached the desktop without the relay: through the Tailscale app, or a router on this network that routes Tailscale addresses.")
                }
            }
            Section("Tailscale endpoints") {
                ForEach(d.endpoints, id: \.self) { Text($0).font(.caption.monospaced()) }
                if d.endpoints.isEmpty { Text("None").foregroundStyle(.secondary) }
            }
            Section {
                if let relay = d.relayURL {
                    LabeledContent("Host", value: relay.host ?? relay.absoluteString)
                    if let info {
                        LabeledContent("Mode", value: info.mode)
                        LabeledContent("Push", value: info.push)
                        if let up = info.upstream { LabeledContent("Upstream", value: URL(string: up)?.host ?? up) }
                        LabeledContent("Notifications to this app") {
                            Text(model.canNotify(info) ? "Yes" : "No").foregroundStyle(model.canNotify(info) ? .green : .orange)
                        }
                    } else {
                        Text("Relay details not loaded yet.").foregroundStyle(.secondary)
                    }
                } else {
                    Text("No relay: requests arrive only over Tailscale while Silo is open.").foregroundStyle(.secondary)
                }
                LabeledContent("Push grant") {
                    if let g = d.grant {
                        Text(Date(timeIntervalSince1970: TimeInterval(g.iat)).formatted(date: .abbreviated, time: .shortened))
                    } else {
                        Text("None").foregroundStyle(.orange)
                    }
                }
                if let w = model.relayWarnings[d.id] {
                    Label(w, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.secondary)
                }
            } header: {
                Text("Relay")
            } footer: {
                Text("To change this desktop's relay, run `silo-agent relay set <url|off>` on it.")
            }
            Section {
                Button("Unpair", role: .destructive) { confirmUnpair = true }
            }
        }
        .navigationTitle(d.name)
        .refreshable {
            await model.refreshRelayInfo(for: d)
            await model.refreshConnection()
        }
        .task(id: d.relay) { if info == nil { await model.refreshRelayInfo(for: d) } }
        .confirmationDialog("Unpair \(d.name)?", isPresented: $confirmUnpair, titleVisibility: .visible) {
            Button("Unpair", role: .destructive) { model.unpair(d); dismiss() }
        } message: {
            Text("This phone forgets the desktop, revokes its push grant at the relay and tells the computer to remove this phone too.")
        }
    }
}
