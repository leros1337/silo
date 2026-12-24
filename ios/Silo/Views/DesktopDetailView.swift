import SiloCore
import SiloProtocol
import SwiftUI

/// One paired desktop: routes, relays (primary and backups, §6.8; for each:
/// host, mode, push mode, upstream, notifications yes/no; read-only: the relays
/// are the desktop's choice, §6.4), push grant status and unpair.
struct DesktopDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let desktopID: String
    @State private var confirmUnpair = false
    @State private var name = ""
    @FocusState private var editingName: Bool

    private var desktop: DesktopRecord? { model.desktops.first { $0.id == desktopID } }

    var body: some View {
        if let d = desktop {
            content(d)
        } else {
            ContentUnavailableView("Desktop removed", systemImage: "desktopcomputer")
        }
    }

    private func saveName(_ d: DesktopRecord) {
        name = model.renameDesktop(d, to: name)
    }

    private func content(_ d: DesktopRecord) -> some View {
        let relays = d.relays
        let missingInfo = relays.contains { model.relayInfo(relay: $0) == nil }
        return List {
            Section {
                LabeledContent("Name") {
                    HStack(spacing: 6) {
                        TextField(d.name, text: $name)
                            .multilineTextAlignment(.trailing)
                            .submitLabel(.done)
                            .autocorrectionDisabled()
                            .focused($editingName)
                            .onSubmit { saveName(d) }
                            .accessibilityIdentifier("desktop-name")
                        Button { editingName = true } label: { Image(systemName: "pencil") }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Rename")
                    }
                }
                if d.customName != nil { LabeledContent("Paired as", value: d.name) }
                if let os = d.os { LabeledContent("OS", value: os) }
                LabeledContent("Fingerprint") { Text(d.fingerprint).font(.callout.monospaced()).textSelection(.enabled) }
                LabeledContent("Paired", value: d.pairedAt.formatted(date: .abbreviated, time: .shortened))
                if !d.isConfirmed { Text("Waiting for confirmation on the computer.").font(.footnote).foregroundStyle(.orange) }
                LabeledContent("ID") { Text(d.id).font(.caption.monospaced()).textSelection(.enabled) }
            } header: {
                InfoHeader("Desktop", info: Text("You can give this computer your own name. It's shown only on this iPhone; the computer keeps its name. Clear the field to go back to the original."))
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
            ForEach(Array(relays.enumerated()), id: \.offset) { i, relay in
                Section {
                    relayDetails(relay)
                } header: {
                    Text(relays.count == 1 ? "Relay" : (i == 0 ? "Primary relay" : "Backup relay \(i)"))
                }
            }
            Section {
                if relays.isEmpty {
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
                Text(relays.isEmpty ? "Relay" : "Notifications")
            } footer: {
                if relays.count > 1 {
                    Text("Replies try the relays in order. The push grant works at every relay that can notify this app. To change the relays, run `silo-agent relay set <url…|off>` on the desktop.")
                } else {
                    Text("To change this desktop's relay, run `silo-agent relay set <url|off>` on it; `silo-agent relay add <url>` adds a backup relay.")
                }
            }
            Section {
                Button("Unpair", role: .destructive) { confirmUnpair = true }
            }
        }
        .navigationTitle(d.displayName)
        .onAppear { name = d.displayName }
        .onChange(of: editingName) { _, editing in if !editing { saveName(d) } }
        .onDisappear { if editingName { saveName(d) } }
        .refreshable {
            await model.refreshRelayInfo(for: d)
            await model.refreshConnection()
        }
        .task(id: relays) { if missingInfo { await model.refreshRelayInfo(for: d) } }
        .confirmationDialog("Unpair \(d.displayName)?", isPresented: $confirmUnpair, titleVisibility: .visible) {
            Button("Unpair", role: .destructive) { model.unpair(d); dismiss() }
        } message: {
            Text("This phone forgets the desktop, revokes its push grant at its relays and tells the computer to remove this phone too.")
        }
    }

    /// Host and `/v1/info` of one relay.
    @ViewBuilder
    private func relayDetails(_ relay: String) -> some View {
        let url = URL(string: relay)
        LabeledContent("Host", value: url?.host ?? relay)
        if let info = model.relayInfo(relay: relay) {
            LabeledContent("Mode", value: info.mode)
            LabeledContent("Push", value: info.push)
            if let up = info.upstream { LabeledContent("Upstream", value: URL(string: up)?.host ?? up) }
            LabeledContent("Notifications to this app") {
                Text(model.canNotify(info) ? "Yes" : "No").foregroundStyle(model.canNotify(info) ? .green : .orange)
            }
        } else {
            Text("Relay details not loaded yet.").foregroundStyle(.secondary)
        }
    }
}
