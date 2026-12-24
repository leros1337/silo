import SiloCore
import SiloKeys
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
                    NavigationLink(value: d.id) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(d.displayName).font(.headline)
                            if !d.isConfirmed {
                                Text("Unconfirmed").font(.caption2).foregroundStyle(.orange)
                            } else if d.isNew() {
                                NewBadge()
                            }
                            if d.grant == nil {
                                Image(systemName: "bell.slash").foregroundStyle(.secondary)
                                    .accessibilityLabel("No notifications")
                            }
                            if let ok = syncResults[d.id] {
                                Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(ok ? .green : .orange)
                            }
                        }
                        Text(d.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
                        Text(d.endpoints.joined(separator: "\n")).font(.caption2).foregroundStyle(.secondary)
                        if d.isConfirmed { DesktopStatusSummary(connection: model.connection?.desktops[d.id]) }
                    }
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
            .connectionIndicator()
            .refreshable {
                model.refresh()
                await model.refreshConnection()
            }
            .navigationDestination(for: String.self) { id in DesktopDetailView(desktopID: id) }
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
            .confirmationDialog("Unpair \(unpairing?.displayName ?? "")?", isPresented: .constant(unpairing != nil), titleVisibility: .visible,
                                presenting: unpairing) { d in
                Button("Unpair", role: .destructive) { model.unpair(d); unpairing = nil }
                Button("Cancel", role: .cancel) { unpairing = nil }
            } message: { _ in
                Text("This phone forgets the desktop and tells the computer to remove this phone too.")
            }
        }
    }
}

/// QR scanner (VisionKit, AVFoundation fallback) plus a paste field for the simulator.
/// Both feed the same parser as deep links: silo://p/<b64u(bytes)> (§5).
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
                        TextField("silo://p/…", text: $pasted)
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
            case .badKey: String(localized: "This QR code is not a valid Silo desktop identity.")
            case .expired: String(localized: "This pairing code has expired. Run silo-agent pair again.")
            case .unsupportedVersion: String(localized: "This pairing link is from a different Silo version. Update Silo and silo-agent.")
            default: String(localized: "Not a Silo pairing code.")
            }
        }
    }
}

/// §5 pairing on the phone: review (name, OS, fingerprint, warning) → biometric
/// authorization → `pair_confirm` → "Confirm on your computer" with the SAS until
/// the computer answers (direct 200/403/408, or a `pair_ack` push).
struct PairConfirmView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let invite: PairingInvite

    enum Stage: Equatable { case review, waiting(sas: String), failed(String) }
    @State private var stage: Stage = .review
    @State private var relayWarning: String?
    @State private var authMode: PairingAuthorization.Mode?

    private var fingerprint: String { PairingCodes.fingerprint(signingPublicKey: invite.sig.data) }
    /// The stored record while waiting (nil once removed after a decline / timeout).
    private var record: DesktopRecord? { model.desktops.first { $0.id == invite.id } }

    var body: some View {
        NavigationStack {
            Group {
                switch stage {
                case .review: review
                case let .waiting(sas): waiting(sas)
                case let .failed(message): failed(message)
                }
            }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(stage == .review ? "Cancel" : "Close") { dismiss() }
                }
            }
        }
        .interactiveDismissDisabled(model.busy)
        .onAppear { authMode = model.pairingAuthMode() }
        // pair_ack (push) or the direct answer updates the stored record.
        .onChange(of: record) { _, r in
            guard case .waiting = stage else { return }
            if r == nil {
                // Removed by a declining pair_ack (or the 10-minute cleanup).
                stage = .failed(PairingOutcome.declined.message ?? "")
            } else if r?.isConfirmed == true {
                model.banner = String(localized: "Paired with \(invite.name).")
                if let relayWarning { model.notice = relayWarning }
                dismiss()
            }
        }
    }

    private var review: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text(invite.name).font(.title2.bold())
                    if let os = invite.os { Text(os).foregroundStyle(.secondary) }
                    Text("Fingerprint").font(.caption).foregroundStyle(.secondary)
                    Text(fingerprint).font(.title3.monospaced().bold()).textSelection(.enabled)
                        .accessibilityIdentifier("pair-fingerprint")
                }
                .padding(.vertical, 4)
                Label("Only pair computers you own. Check that this fingerprint matches the one shown by `silo-agent pair`.",
                      systemImage: "exclamationmark.shield")
                    .font(.footnote).foregroundStyle(.orange)
            }
            Section("Routes") {
                ForEach(invite.endpoints, id: \.self) { Text($0).font(.caption.monospaced()) }
                if let relay = invite.relay { LabeledContent("Relay") { Text(relay).font(.caption) } }
                if invite.relay == nil {
                    Text("This desktop has no relay; requests arrive only while Silo is open.").font(.footnote).foregroundStyle(.orange)
                }
            }
            Section {
                LabeledContent("Keys shared", value: "\(model.keys.count)")
                if let w = authMode?.warning {
                    Label(w, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.orange)
                }
                if authMode == nil {
                    Text("\(BiometryKind.current.name) is locked. Unlock it with your passcode in Settings, then try again.").font(.footnote).foregroundStyle(.red)
                }
            } footer: {
                Text("Only public keys are sent. You will confirm a 6-digit code on the computer.")
            }
            Section {
                Button {
                    Task { await pair() }
                } label: {
                    Label(authMode == .biometrics ? "Pair with \(BiometryKind.current.name)" : "Pair", systemImage: BiometryKind.current.symbol).frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.busy || authMode == nil)
            }
        }
        .navigationTitle("Pair with \(invite.name)?")
    }

    private func waiting(_ sas: String) -> some View {
        VStack(spacing: 20) {
            Spacer()
            Text("Confirm on your computer").font(.title2.bold())
            Text(PairingCodes.formatSAS(sas))
                .font(.system(size: 64, weight: .bold, design: .monospaced))
                .accessibilityIdentifier("pair-sas")
            Text("Answer y in silo-agent if it shows the same code.").foregroundStyle(.secondary).multilineTextAlignment(.center)
            VStack(spacing: 4) {
                Text(invite.name).font(.headline)
                Text(fingerprint).font(.callout.monospaced()).foregroundStyle(.secondary)
            }
            ProgressView("Waiting for the computer…")
            Spacer()
        }
        .padding()
        .navigationTitle("Pairing")
    }

    private func failed(_ message: String) -> some View {
        ContentUnavailableView {
            Label("Not paired", systemImage: "xmark.octagon")
        } description: {
            Text(message)
        } actions: {
            Button("Close") { dismiss() }
        }
    }

    private func pair() async {
        // Biometric authorization first; cancel / failure aborts with nothing sent.
        do {
            try await model.authorizePairing(desktopName: invite.name)
        } catch {
            return
        }
        guard let sas = model.pairingSAS(invite) else { return }
        stage = .waiting(sas: sas)
        let result = await model.pair(invite)
        relayWarning = result.relayWarning.flatMap { $0 == .noRelay ? nil : $0.message }
        switch result.outcome {
        case .confirmed:
            model.banner = String(localized: "Paired with \(invite.name).")
            if let relayWarning { model.notice = relayWarning }
            dismiss()
        case .awaitingAck:
            break // keep showing the SAS until the pair_ack push arrives (or 10 min cleanup)
        case .declined, .timedOut, .failed:
            stage = .failed(result.outcome.message ?? "")
        }
    }
}
