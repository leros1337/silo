import SiloCore
import SiloKeys
import SiloProtocol
import SiloSSH
import SwiftUI
import UIKit

struct KeysView: View {
    @Environment(AppModel.self) private var model
    @State private var creating = false
    @State private var importing = false
    @AppStorage("backupTipDismissed") private var backupTipDismissed = false

    var body: some View {
        NavigationStack {
            List {
                if KeyAdvice.showBackupTip(keyCount: model.keys.count, dismissed: backupTipDismissed) {
                    Section {
                        HStack(alignment: .top) {
                            Label(Strings.backupTip, systemImage: "lightbulb")
                                .font(.footnote)
                            Spacer()
                            Button("Dismiss", systemImage: "xmark") { backupTipDismissed = true }
                                .labelStyle(.iconOnly)
                                .buttonStyle(.borderless)
                        }
                        .accessibilityIdentifier("backup-tip")
                    }
                }
                ForEach(model.keys) { key in
                    NavigationLink(value: key.id) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(key.name).font(.headline)
                                AlgorithmBadge(algorithm: key.algorithm)
                                StorageBadge(storage: key.storage)
                                if key.invalidated { InvalidatedBadge() }
                            }
                            Text(key.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                            PolicyLabel(policy: key.policy)
                        }
                    }
                }
            }
            .overlay {
                if model.keys.isEmpty {
                    ContentUnavailableView("No keys", systemImage: "key",
                                           description: Text("Create an SSH key. It is generated in the Secure Enclave and never leaves this iPhone."))
                }
            }
            .navigationTitle("Keys")
            .connectionIndicator()
            .refreshable {
                model.refresh()
                await model.refreshConnection()
            }
            .navigationDestination(for: String.self) { id in KeyDetailView(keyID: id) }
            .toolbar {
                Menu {
                    Button("New key", systemImage: "plus") { creating = true }
                    Button("Import key…", systemImage: "square.and.arrow.down") { importing = true }
                } label: {
                    Label("New key", systemImage: "plus")
                }
            }
            .sheet(isPresented: $creating) { CreateKeyView() }
            .sheet(isPresented: $importing) { ImportKeyView() }
        }
    }
}

struct PolicyLabel: View {
    let policy: KeyPolicy
    var body: some View {
        Label(Strings.policyName(policy), systemImage: Self.icon(policy)).font(.caption).foregroundStyle(.secondary)
    }

    static func icon(_ p: KeyPolicy) -> String {
        switch p {
        case .userPresence: BiometryKind.current.symbol
        case .biometry: "lock.shield"
        case .presence: "hand.tap"
        case .timed: "timer"
        }
    }
}

/// Icon and title side by side. The default style inside a `LabeledContent` list row
/// makes the row several times too tall and indents its separator to the title.
struct InlineLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 4) {
            configuration.icon
            configuration.title
        }
    }
}

struct AlgorithmBadge: View {
    let algorithm: SSHKeyAlgorithm
    var body: some View {
        if algorithm == .mldsa87 {
            Text(algorithm.displayName)
                .font(.caption2.weight(.semibold))
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(.purple.opacity(0.15), in: .capsule)
                .foregroundStyle(.purple)
        }
    }
}

struct InvalidatedBadge: View {
    var body: some View {
        Text(Strings.invalidatedBadge)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(.red, in: .capsule)
            .foregroundStyle(.white)
            .accessibilityIdentifier("invalidated-badge")
    }
}

/// Inline footnote warning with an exclamation icon (ML-DSA compatibility, strict policy).
struct InlineWarning: View {
    let text: String
    var identifier = "inline-warning"
    var body: some View {
        Label {
            Text(text)
        } icon: {
            Image(systemName: "exclamationmark.triangle")
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .accessibilityIdentifier(identifier)
    }
}

/// Required wherever a timed key is created, imported or shown (§4.4.1).
struct TimedKeyWarning: View {
    var body: some View {
        Label(Strings.timedWarning, systemImage: "exclamationmark.shield")
            .font(.footnote)
            .foregroundStyle(.orange)
            .accessibilityIdentifier("timed-warning")
    }
}

struct CreateKeyView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var policy: KeyPolicy
    @State private var algorithm: SSHKeyAlgorithm
    @State private var software: Bool
    @State private var softwareAlgorithm: SSHKeyAlgorithm
    @State private var error: String?

    /// Pre-filled values are used by "Create replacement" for an invalidated key.
    init(name: String = "", policy: KeyPolicy = .default, algorithm: SSHKeyAlgorithm = .ecdsaP256, software: Bool = false) {
        _name = State(initialValue: name)
        _policy = State(initialValue: policy)
        _algorithm = State(initialValue: SSHKeyAlgorithm.supported.contains(algorithm) ? algorithm : .ecdsaP256)
        _software = State(initialValue: software)
        // Ed25519 by default; a replacement keeps the old software key type.
        _softwareAlgorithm = State(initialValue: software && SSHKeyAlgorithm.software.contains(algorithm) ? algorithm : .ed25519)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Name (e.g. GitHub)", text: $name)
                        .textInputAutocapitalization(.never)
                }
                // ML-DSA-87 needs iOS 26 (Secure Enclave / CryptoKit); older systems only offer P-256.
                if !software, SSHKeyAlgorithm.supported.count > 1 {
                    Section {
                        Picker("Algorithm", selection: $algorithm) {
                            ForEach(SSHKeyAlgorithm.supported) { a in
                                Text(Strings.algorithmPickerTitle(a)).tag(a)
                            }
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()
                        if algorithm == .mldsa87 {
                            InlineWarning(text: Strings.mldsaCreateWarning, identifier: "mldsa-warning")
                        }
                    } header: {
                        Text("Algorithm")
                    }
                }
                Section {
                    Picker("Approval", selection: $policy) {
                        ForEach(KeyPolicy.allCases) { p in
                            Label(Strings.policyName(p), systemImage: PolicyLabel.icon(p)).tag(p)
                        }
                    }
                    .pickerStyle(.inline)
                    .labelsHidden()
                    switch policy {
                    case .biometry: InlineWarning(text: Strings.strictWarning, identifier: "strict-warning")
                    case .userPresence: Text(Strings.userPresenceFooter).font(.footnote).foregroundStyle(.secondary)
                    case .presence: Text(Strings.presenceFooter).font(.footnote).foregroundStyle(.secondary)
                    case .timed:
                        Text(Strings.timedFooter).font(.footnote).foregroundStyle(.secondary)
                        TimedKeyWarning()
                    }
                } header: {
                    Text("Approval")
                }
                Section {
                    Toggle("Software key", isOn: $software.animation())
                    if software {
                        Picker("Algorithm", selection: $softwareAlgorithm) {
                            ForEach(SSHKeyAlgorithm.software) { a in Text(a.displayName).tag(a) }
                        }
                        SoftwareKeyWarning()
                    }
                } header: {
                    Text("Advanced: software key")
                } footer: {
                    if !software { Text("For servers that need Ed25519 or P-384/P-521. Secure Enclave keys stay the default.") }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("New SSH key")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        do {
                            if software {
                                try model.createSoftwareKey(name: name, policy: policy, algorithm: softwareAlgorithm)
                            } else {
                                try model.createKey(name: name, policy: policy, algorithm: algorithm)
                            }
                            dismiss()
                        } catch {
                            self.error = String(localized: "Could not create the key.")
                        }
                    }
                    .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }
}

struct KeyDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let keyID: String
    @AppStorage("allowedSignersPrincipal") private var principal = ""
    @State private var confirmDelete = false
    @State private var replacing = false
    @State private var exporting = false

    private var key: SSHKey? { model.keys.first { $0.id == keyID } }

    var body: some View {
        if let key { content(key) } else { ContentUnavailableView("Key deleted", systemImage: "key") }
    }

    private func content(_ key: SSHKey) -> some View {
        let allowedSigners = key.sshPublicKey.allowedSignersLine(principal: principal.isEmpty ? "you@example.com" : principal)
        return List {
            if key.invalidated {
                Section {
                    Label(RequestSummary.invalidatedMessage(storage: key.storage), systemImage: "exclamationmark.octagon.fill")
                        .foregroundStyle(.red)
                    Button("Create replacement", systemImage: "plus.circle") { replacing = true }
                    Button("Delete key", role: .destructive) { confirmDelete = true }
                }
            }
            if key.algorithm == .mldsa87 {
                Section { InlineWarning(text: Strings.mldsaShortWarning, identifier: "mldsa-warning") }
            }
            if key.policy == .timed {
                Section { TimedKeyWarning() }
            }
            if key.isSoftware {
                Section {
                    SoftwareKeyWarning()
                    if !key.invalidated {
                        Button("Export private key…", systemImage: "square.and.arrow.up") { exporting = true }
                    }
                }
            }
            Section("Public key") {
                Text(key.authorizedKeysLine).font(.caption.monospaced()).textSelection(.enabled)
                Button("Copy public key", systemImage: "doc.on.doc") { UIPasteboard.general.string = key.authorizedKeysLine }
                ShareLink(item: key.authorizedKeysLine, subject: Text("\(key.name).pub")) { Label("Share", systemImage: "square.and.arrow.up") }
            }
            Section("Fingerprint") {
                Text(key.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
            }
            Section {
                TextField("Principal (your git email)", text: $principal)
                    .textInputAutocapitalization(.never).keyboardType(.emailAddress)
                Text(allowedSigners).font(.caption.monospaced()).textSelection(.enabled)
                Button("Copy allowed_signers line", systemImage: "doc.on.doc") { UIPasteboard.general.string = allowedSigners }
            } header: {
                Text("allowed_signers")
            } footer: {
                Text("Add to the file named by git's gpg.ssh.allowedSignersFile to verify commits signed with this key.")
            }
            Section("Details") {
                LabeledContent("Algorithm", value: key.algorithm.displayName)
                LabeledContent("Approval") { PolicyLabel(policy: key.policy).labelStyle(InlineLabelStyle()) }
                LabeledContent("Created", value: key.created.formatted(date: .abbreviated, time: .shortened))
                LabeledContent("Storage") { StorageBadge(storage: key.storage) }
                if !key.isSoftware {
                    Text(Strings.seNotExportable).font(.footnote).foregroundStyle(.secondary)
                    if model.showsSoftwareKeyNotices {
                        Text("Simulator: Secure Enclave keys are emulated in software here.").font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
            if !key.invalidated {
                Section {
                    Button("Delete key", role: .destructive) { confirmDelete = true }
                }
            }
        }
        .navigationTitle(key.name)
        .sheet(isPresented: $replacing) {
            CreateKeyView(name: key.name, policy: key.policy, algorithm: key.algorithm, software: key.isSoftware)
        }
        .sheet(isPresented: $exporting) { ExportKeyView(key: key) }
        .confirmationDialog("Delete \(key.name)?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete key", role: .destructive) { model.deleteKey(key); dismiss() }
        } message: {
            Text("The private key is destroyed. Servers and Git hosts that trust it will stop accepting it. This cannot be undone.")
        }
    }
}
