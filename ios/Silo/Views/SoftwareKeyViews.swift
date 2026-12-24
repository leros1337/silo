import SiloCore
import SiloKeys
import SiloProtocol
import SiloSSH
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// "Secure Enclave" / "Software" badge.
struct StorageBadge: View {
    let storage: KeyStorageKind
    var body: some View {
        Text(Strings.storageName(storage))
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background((storage == .software ? Color.orange : Color.green).opacity(0.15), in: .capsule)
            .foregroundStyle(storage == .software ? Color.orange : Color.green)
            .accessibilityIdentifier("storage-badge")
    }
}

/// The user's required software-key warning (verbatim, String Catalog).
struct SoftwareKeyWarning: View {
    var body: some View { InlineWarning(text: Strings.softwareWarning, identifier: "software-warning") }
}

/// Import an OpenSSH private key (plain or bcrypt + aes256-ctr) or a PKCS#8 / SEC1
/// ECDSA PEM, from a pasted text or a file. RSA and unknown types are rejected.
struct ImportKeyView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var passphrase = ""
    @State private var name = ""
    @State private var policy: KeyPolicy = .default
    @State private var picking = false
    @State private var parsed: ImportedKey?
    @State private var error: String?

    private var needsPassphrase: Bool {
        text.contains(PEMArmor.begin("OPENSSH")) && OpenSSHPrivateKey.isEncrypted(text)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SoftwareKeyWarning()
                }
                Section {
                    TextEditor(text: $text)
                        .font(.caption.monospaced())
                        .frame(minHeight: 120)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .onChange(of: text) { parsed = nil; error = nil }
                    HStack {
                        Button("Paste", systemImage: "doc.on.clipboard") { text = UIPasteboard.general.string ?? "" }
                        Spacer()
                        Button("Choose file", systemImage: "folder") { picking = true }
                    }
                    .buttonStyle(.borderless)
                } header: {
                    Text("Private key")
                } footer: {
                    Text("OpenSSH (ssh-keygen) or PKCS#8 PEM. Ed25519 and ECDSA P-256/384/521; RSA is not supported.")
                }
                if needsPassphrase {
                    Section("Passphrase") {
                        SecureField("Passphrase", text: $passphrase)
                            .textContentType(.password)
                    }
                }
                if let parsed {
                    Section("Key") {
                        LabeledContent("Type", value: parsed.algorithm.displayName)
                        Text(parsed.publicKey.fingerprint).font(.caption.monospaced())
                        TextField("Name", text: $name)
                        Picker("Approval", selection: $policy) {
                            ForEach(KeyPolicy.allCases) { p in Text(Strings.policyName(p)).tag(p) }
                        }
                        if policy == .biometry { InlineWarning(text: Strings.strictWarning, identifier: "strict-warning") }
                        if policy == .timed { TimedKeyWarning() }
                    }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Import key")
            .navigationBarTitleDisplayMode(.inline)
            .fileImporter(isPresented: $picking, allowedContentTypes: [.data, .plainText, .text]) { result in
                guard case let .success(url) = result else { return }
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if let d = try? Data(contentsOf: url), d.count < 64 * 1024, let s = String(data: d, encoding: .utf8) {
                    text = s
                } else {
                    error = String(localized: "That file isn't a text private key.")
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { wipeAndDismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    if parsed == nil {
                        Button("Read") { read() }.disabled(text.isEmpty || (needsPassphrase && passphrase.isEmpty))
                    } else {
                        Button("Import") { importKey() }.disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }
            }
        }
    }

    private func read() {
        do {
            let k = try PrivateKeyImport.parse(text, passphrase: needsPassphrase ? passphrase : nil)
            parsed = k
            if name.isEmpty { name = k.comment }
            error = nil
        } catch {
            self.error = switch error {
            case .unsupportedKeyType(let t) where t == "ssh-rsa": String(localized: "RSA keys aren't supported. Use Ed25519 or ECDSA.")
            case .unsupportedKeyType(let t): String(localized: "Unsupported key type: \(t).")
            case .unsupportedCipher(let c): String(localized: "Unsupported encryption: \(c). Re-encrypt it with ssh-keygen -p.")
            case .passphraseRequired: String(localized: "This key is encrypted. Enter its passphrase.")
            case .wrongPassphrase: String(localized: "Wrong passphrase.")
            case .notAKey, .corrupt: String(localized: "This doesn't look like a valid private key.")
            }
        }
    }

    private func importKey() {
        guard let k = parsed else { return }
        do {
            try model.importKey(k, name: name, policy: policy)
            wipeAndDismiss()
        } catch {
            self.error = String(localized: "Could not import the key.")
        }
    }

    private func wipeAndDismiss() {
        parsed?.privateKey.wipe()
        parsed = nil
        text = ""
        passphrase = ""
        dismiss()
    }
}

/// Text file for the Files exporter.
struct PrivateKeyFile: FileDocument {
    static let readableContentTypes: [UTType] = [.plainText]
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws { text = "" }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: Data(text.utf8)) }
}

/// Export a software key as an OpenSSH private key. Authentication first; a
/// passphrase is strongly recommended (none needs a second confirmation).
struct ExportKeyView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let key: SSHKey
    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var confirmNoPassphrase = false
    @State private var exported: String?
    @State private var fileURL: URL?
    @State private var saving = false
    @State private var error: String?

    private var fileName: String {
        switch key.algorithm {
        case .ed25519: "id_ed25519"
        default: "id_ecdsa"
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section { SoftwareKeyWarning() }
                if let exported {
                    Section {
                        if let fileURL {
                            ShareLink(item: fileURL) { Label("Share…", systemImage: "square.and.arrow.up") }
                        }
                        Button("Save to Files…", systemImage: "folder") { saving = true }
                        Button("Copy (this device only, 60 s)", systemImage: "doc.on.doc") { copy(exported) }
                    } header: {
                        Text(passphrase.isEmpty ? "Exported without a passphrase" : "Exported with a passphrase")
                    }
                } else {
                    Section {
                        SecureField("Passphrase", text: $passphrase).textContentType(.newPassword)
                        SecureField("Repeat passphrase", text: $confirm).textContentType(.newPassword)
                    } header: {
                        Text("Passphrase (strongly recommended)")
                    } footer: {
                        Text("Encrypted like ssh-keygen: bcrypt (16 rounds) + aes256-ctr.")
                    }
                    Section {
                        Button("Export", systemImage: "key.horizontal") {
                            if passphrase.isEmpty { confirmNoPassphrase = true } else { Task { await export() } }
                        }
                        .disabled(passphrase != confirm)
                    }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Export \(key.name)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { cleanUp(); dismiss() } } }
            .confirmationDialog(Strings.exportWithoutPassphraseConfirm, isPresented: $confirmNoPassphrase, titleVisibility: .visible) {
                Button("Export without passphrase", role: .destructive) { Task { await export() } }
            }
            .fileExporter(isPresented: $saving, document: exported.map { PrivateKeyFile(text: $0) },
                          contentType: .plainText, defaultFilename: fileName) { _ in }
            .onDisappear { cleanUp() }
        }
    }

    private func export() async {
        do {
            let text = try await model.exportKey(key, passphrase: passphrase.isEmpty ? nil : passphrase)
            exported = text
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let url = dir.appendingPathComponent(fileName)
            try Data(text.utf8).write(to: url, options: [.completeFileProtection])
            fileURL = url
        } catch KeyStoreError.invalidated {
            error = RequestSummary.invalidatedMessage(storage: .software)
        } catch {
            self.error = String(localized: "Export cancelled or failed.")
        }
    }

    /// Local-only, expiring clipboard (never synced via Universal Clipboard).
    private func copy(_ text: String) {
        let policy = SensitiveClipboard.policy()
        UIPasteboard.general.setItems([[UTType.plainText.identifier: text]],
                                      options: [.localOnly: policy.localOnly, .expirationDate: policy.expiration])
        model.banner = String(localized: "Copied. The clipboard clears in 60 seconds.")
    }

    private func cleanUp() {
        if let fileURL { try? FileManager.default.removeItem(at: fileURL.deletingLastPathComponent()) }
        fileURL = nil
        exported = nil
        passphrase = ""
        confirm = ""
    }
}
