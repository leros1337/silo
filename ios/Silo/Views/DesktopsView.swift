import SiloCore
import SiloProtocol
import SwiftUI
import UIKit

struct DesktopsView: View {
    @Environment(AppModel.self) private var model
    @State private var scanning = false
    @State private var syncing = false
    @State private var syncResults: [String: Bool] = [:]
    @State private var unpairing: DesktopRecord?

    var body: some View {
        NavigationStack {
            List {
                ForEach(model.desktops) { d in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(d.name).font(.headline)
                            if let ok = syncResults[d.id] {
                                Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(ok ? .green : .orange)
                            }
                        }
                        Text(d.id).font(.caption.monospaced()).foregroundStyle(.secondary)
                        Text(d.endpoints.joined(separator: "\n")).font(.caption2).foregroundStyle(.secondary)
                    }
                    .swipeActions {
                        Button("Unpair", role: .destructive) { unpairing = d }
                    }
                }
            }
            .overlay {
                if model.desktops.isEmpty {
                    ContentUnavailableView("No desktops", systemImage: "desktopcomputer",
                                           description: Text("Run `silo-agent pair` on your computer and scan the QR code."))
                }
            }
            .navigationTitle("Desktops")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Pair", systemImage: "qrcode.viewfinder") { scanning = true }
                }
                ToolbarItem(placement: .secondaryAction) {
                    Button("Sync keys", systemImage: "arrow.triangle.2.circlepath") {
                        syncing = true
                        Task { syncResults = await model.syncAll(); syncing = false }
                    }
                    .disabled(model.desktops.isEmpty || syncing)
                }
            }
            .sheet(isPresented: $scanning) { ScanPairingView() }
            .confirmationDialog("Unpair \(unpairing?.name ?? "")?", isPresented: .constant(unpairing != nil), titleVisibility: .visible,
                                presenting: unpairing) { d in
                Button("Unpair", role: .destructive) { model.unpair(d); unpairing = nil }
                Button("Cancel", role: .cancel) { unpairing = nil }
            } message: { _ in
                Text("This phone forgets the desktop. Also remove the phone on the desktop with silo-agent.")
            }
        }
    }
}

/// QR scanner (VisionKit, AVFoundation fallback) plus a paste field for the simulator.
struct ScanPairingView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var pasted = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                QRScannerView { handle($0) }
                    .frame(maxWidth: .infinity)
                    .frame(height: 320)
                    .clipShape(.rect(cornerRadius: 16))
                VStack(alignment: .leading) {
                    Text("Or paste the pairing link").font(.subheadline)
                    HStack {
                        TextField("silo://pair?p=…", text: $pasted)
                            .textFieldStyle(.roundedBorder)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button("Paste") { pasted = UIPasteboard.general.string ?? "" }
                    }
                    Button("Continue") { handle(pasted) }
                        .buttonStyle(.borderedProminent)
                        .disabled(pasted.isEmpty)
                }
                if let error { Text(error).foregroundStyle(.red).font(.footnote) }
                Spacer()
            }
            .padding()
            .navigationTitle("Pair desktop")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
    }

    private func handle(_ string: String) {
        do {
            let invite = try PairingInvite.parse(string, now: model.now)
            dismiss()
            model.pairingInvite = invite
        } catch {
            self.error = switch error {
            case .idMismatch, .badKey: String(localized: "This QR code is not a valid Silo desktop identity.")
            case .expired: String(localized: "This pairing code has expired. Run silo-agent pair again.")
            case .unsupportedVersion: String(localized: "This desktop uses a newer Silo protocol.")
            default: String(localized: "Not a Silo pairing code.")
            }
        }
    }
}

struct PairConfirmView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let invite: PairingInvite
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Desktop") {
                    LabeledContent("Name", value: invite.name)
                    if let os = invite.os { LabeledContent("OS", value: os) }
                    LabeledContent("ID") { Text(invite.id).font(.caption.monospaced()) }
                }
                Section("Routes") {
                    ForEach(invite.endpoints, id: \.self) { Text($0).font(.caption.monospaced()) }
                    if let relay = invite.relay { LabeledContent("Relay") { Text(relay).font(.caption) } }
                }
                Section {
                    LabeledContent("Keys shared", value: "\(model.keys.count)")
                    if model.apnsToken.isEmpty {
                        Text("Push notifications are not registered yet; the desktop cannot reach this phone until it syncs a token.")
                            .font(.footnote).foregroundStyle(.orange)
                    }
                } footer: {
                    Text("Check that the ID matches what silo-agent prints. Only public keys are sent.")
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Pair with \(invite.name)?")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    if model.busy { ProgressView() } else {
                        Button("Pair") {
                            Task {
                                do {
                                    try await model.pair(invite)
                                    model.banner = String(localized: "Paired with \(invite.name).")
                                    dismiss()
                                } catch DeliveryError.rejected(let status) {
                                    error = String(localized: "The desktop refused pairing (HTTP \(status)). The code may be used or expired.")
                                } catch {
                                    self.error = String(localized: "Could not reach the desktop over Tailscale or the relay.")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
