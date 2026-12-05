import SiloKeys
import SiloProtocol
import SiloSSH
import SwiftUI
import UIKit

struct KeysView: View {
    @Environment(AppModel.self) private var model
    @State private var creating = false

    var body: some View {
        NavigationStack {
            List {
                ForEach(model.keys) { key in
                    NavigationLink(value: key) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(key.name).font(.headline)
                                AlgorithmBadge(algorithm: key.algorithm)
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
            .navigationDestination(for: SSHKey.self) { KeyDetailView(key: $0) }
            .toolbar {
                Button("New key", systemImage: "plus") { creating = true }
            }
            .sheet(isPresented: $creating) { CreateKeyView() }
        }
    }
}

struct PolicyLabel: View {
    let policy: KeyPolicy
    var body: some View {
        switch policy {
        case .biometry: Label("Face ID every use", systemImage: "faceid").font(.caption).foregroundStyle(.secondary)
        case .presence: Label("Unlocked + tap", systemImage: "hand.tap").font(.caption).foregroundStyle(.secondary)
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

/// Inline compatibility warning (PROTOCOL.md §8.1).
struct MLDSAWarning: View {
    let text: String
    var body: some View {
        Label {
            Text(text)
        } icon: {
            Image(systemName: "exclamationmark.triangle")
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .accessibilityIdentifier("mldsa-warning")
    }
}

struct CreateKeyView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var policy: KeyPolicy = .biometry
    @State private var algorithm: SSHKeyAlgorithm = .ecdsaP256
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Name (e.g. GitHub)", text: $name)
                        .textInputAutocapitalization(.never)
                }
                // ML-DSA-87 needs iOS 26 (Secure Enclave / CryptoKit); older systems only offer P-256.
                if SSHKeyAlgorithm.supported.count > 1 {
                    Section {
                        Picker("Algorithm", selection: $algorithm) {
                            ForEach(SSHKeyAlgorithm.supported) { a in
                                Text(Strings.algorithmPickerTitle(a)).tag(a)
                            }
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()
                        if algorithm == .mldsa87 {
                            MLDSAWarning(text: Strings.mldsaCreateWarning)
                        }
                    } header: {
                        Text("Algorithm")
                    }
                }
                Section {
                    Picker("Approval", selection: $policy) {
                        Text("Face ID").tag(KeyPolicy.biometry)
                        Text("Presence").tag(KeyPolicy.presence)
                    }
                    .pickerStyle(.segmented)
                } footer: {
                    switch policy {
                    case .biometry:
                        Text("Every signature needs Face ID (or Touch ID) from the currently enrolled set. Changing enrolled faces/fingers makes the key unusable.")
                    case .presence:
                        Text("The phone must be unlocked and you tap Approve on the notification. No app launch or Face ID per use.")
                    }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("New SSH key")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        do { try model.createKey(name: name, policy: policy, algorithm: algorithm); dismiss() } catch {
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
    let key: SSHKey
    @AppStorage("allowedSignersPrincipal") private var principal = ""
    @State private var confirmDelete = false

    private var allowedSigners: String {
        key.sshPublicKey.allowedSignersLine(principal: principal.isEmpty ? "you@example.com" : principal)
    }

    var body: some View {
        List {
            if key.algorithm == .mldsa87 {
                Section { MLDSAWarning(text: Strings.mldsaShortWarning) }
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
                LabeledContent("Approval") { PolicyLabel(policy: key.policy) }
                LabeledContent("Created", value: key.created.formatted(date: .abbreviated, time: .shortened))
                LabeledContent("Storage", value: model.usesSoftwareKeys ? String(localized: "Software (simulator)") : String(localized: "Secure Enclave"))
            }
            Section {
                Button("Delete key", role: .destructive) { confirmDelete = true }
            }
        }
        .navigationTitle(key.name)
        .confirmationDialog("Delete \(key.name)?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete key", role: .destructive) { model.deleteKey(key); dismiss() }
        } message: {
            Text("The private key is destroyed. Servers and Git hosts that trust it will stop accepting it. This cannot be undone.")
        }
    }
}
