// Storage layout adapted from Secretive's SecureEnclaveStore.swift (saveKey /
// loadSecrets / delete: one generic-password item per key, opaque SE handle as
// the value, JSON attributes — including the key type — in kSecAttrGeneric).
// Copyright (c) 2020 Max Goedjen. MIT License, see ios/THIRD_PARTY_NOTICES.md.

import Foundation
import LocalAuthentication
import SiloProtocol
import SiloSSH

/// An SSH key held by the phone.
public struct SSHKey: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public var name: String
    public var policy: KeyPolicy
    public var created: Date
    public var algorithm: SSHKeyAlgorithm
    /// P-256: X9.63 point (65 bytes). ML-DSA-87: FIPS 204 public key (2592 bytes).
    public let publicKey: Data
    /// Strict (`biometry`) key invalidated by a Face ID / Touch ID enrolment change.
    /// Such a key can never sign again; it is kept until the user deletes it.
    public var invalidated: Bool
    /// Secure Enclave (default) or software (extractable, §8.2).
    public var storage: KeyStorageKind

    public init(id: String, name: String, policy: KeyPolicy, created: Date,
                algorithm: SSHKeyAlgorithm = .ecdsaP256, publicKey: Data, invalidated: Bool = false,
                storage: KeyStorageKind = .secureEnclave) {
        self.id = id; self.name = name; self.policy = policy; self.created = created
        self.algorithm = algorithm; self.publicKey = publicKey; self.invalidated = invalidated; self.storage = storage
    }

    public var isSoftware: Bool { storage == .software }

    /// Validated when the key was created / loaded.
    public var sshPublicKey: SSHPublicKey { try! SSHPublicKey(algorithm: algorithm, keyData: publicKey) }
    public var blob: Data { sshPublicKey.blob }
    public var fingerprint: String { sshPublicKey.fingerprint }
    /// Entry for `pair_confirm` / `phone_update`.
    public var record: KeyRecord {
        KeyRecord(name: name, blob: B64(blob), policy: policy.wireValue, timed: policy == .timed ? true : nil,
                  storage: storage == .software ? .software : nil)
    }
    /// `.pub` / authorized_keys line with a "name@silo" comment.
    public var authorizedKeysLine: String { sshPublicKey.authorizedKeysLine(comment: "\(name)@silo") }
}

public enum KeyStoreError: Error, Equatable, Sendable {
    case notFound
    case invalidName
    case corrupt
    /// Strict key invalidated by a biometric enrolment change (§4.4).
    case invalidated
    /// Secure Enclave keys can't be exported.
    case notExportable
    /// Software keys support Ed25519 and ECDSA P-256/384/521 only.
    case unsupportedAlgorithm
}

public protocol SSHKeyStore: Sendable {
    var isHardwareBacked: Bool { get }
    func list() throws -> [SSHKey]
    func create(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> SSHKey
    func delete(id: String) throws
    /// Native signature (P-256 raw r‖s over SHA-256(data); ML-DSA-87 over data).
    /// `context` is an (optionally pre-evaluated) LAContext.
    func sign(_ data: Data, keyID: String, context: LAContext?) throws -> Data
    /// Compares strict keys' recorded biometric state with the current one and
    /// marks changed ones invalidated. Returns the keys newly invalidated.
    func checkInvalidation() throws -> [SSHKey]
    /// Software keys (§8.2).
    func createSoftware(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> SSHKey
    func importSoftware(name: String, policy: KeyPolicy, key: ImportedKey) throws -> SSHKey
    func exportOpenSSH(keyID: String, passphrase: String?, context: LAContext?, rounds: Int) throws -> String
}

extension SSHKeyStore {
    public func checkInvalidation() throws -> [SSHKey] { [] }
    public func createSoftware(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> SSHKey {
        throw KeyStoreError.unsupportedAlgorithm
    }
    public func importSoftware(name: String, policy: KeyPolicy, key: ImportedKey) throws -> SSHKey {
        throw KeyStoreError.unsupportedAlgorithm
    }
    public func exportOpenSSH(keyID: String, passphrase: String?, context: LAContext?, rounds: Int) throws -> String {
        throw KeyStoreError.notExportable
    }
    public func exportOpenSSH(keyID: String, passphrase: String?, context: LAContext?) throws -> String {
        try exportOpenSSH(keyID: keyID, passphrase: passphrase, context: context, rounds: 16)
    }

    public func create(name: String, policy: KeyPolicy) throws -> SSHKey {
        try create(name: name, policy: policy, algorithm: .ecdsaP256)
    }

    /// Signs and wraps the result as an SSH signature blob (§8 / §8.1).
    public func signatureBlob(_ data: Data, key: SSHKey, context: LAContext?) throws -> Data {
        try SSHSignature.blob(algorithm: key.algorithm, signature: sign(data, keyID: key.id, context: context))
    }
}

/// SSH keys persisted in a `SecretStorage` (the keychain in the app), with
/// key material from a `SigningKeyBackend` (Secure Enclave on device).
public struct KeychainSSHKeyStore: SSHKeyStore {
    struct Metadata: Codable {
        var name: String
        var policy: KeyPolicy
        var created: Date
        /// Absent in metadata written before ML-DSA support → P-256.
        var algorithm: SSHKeyAlgorithm?
        var publicKey: Data
        /// `biometry` keys: biometric domain state at creation (absent for older keys).
        var biometryState: Data?
        /// OS major version the state was recorded on (the hash may change across major updates).
        var biometryOS: Int?
        var invalidated: Bool?
        /// Absent in older metadata → Secure Enclave.
        var storage: KeyStorageKind?

        var resolvedAlgorithm: SSHKeyAlgorithm { algorithm ?? .ecdsaP256 }
    }

    let storage: any SecretStorage
    /// Where `timed` keys go: a group the notification extension can read. The
    /// extension's own store has only this one (as `storage`).
    let timedStorage: (any SecretStorage)?
    let backend: any SigningKeyBackend
    let biometry: any BiometryStateProvider

    public init(storage: any SecretStorage, timedStorage: (any SecretStorage)? = nil, backend: any SigningKeyBackend,
                biometryState: any BiometryStateProvider = SystemBiometryStateProvider()) {
        self.storage = storage
        self.timedStorage = timedStorage
        self.backend = backend
        self.biometry = biometryState
    }

    public var isHardwareBacked: Bool { backend.isHardwareBacked }

    private func item(_ id: String) throws -> StoredItem? {
        if let i = try storage.get(account: id) { return i }
        return try timedStorage?.get(account: id)
    }

    private func items() throws -> [StoredItem] { try storage.all() + (timedStorage?.all() ?? []) }

    private func metadata(_ item: StoredItem) -> Metadata? {
        guard let m = item.metadata, let meta = try? JSONDecoder().decode(Metadata.self, from: m),
              (try? SSHPublicKey(algorithm: meta.resolvedAlgorithm, keyData: meta.publicKey)) != nil
        else { return nil }
        return meta
    }

    private func decode(_ item: StoredItem) -> SSHKey? {
        guard let meta = metadata(item) else { return nil }
        return SSHKey(id: item.account, name: meta.name, policy: meta.policy, created: meta.created,
                      algorithm: meta.resolvedAlgorithm, publicKey: meta.publicKey, invalidated: meta.invalidated ?? false,
                      storage: meta.storage ?? .secureEnclave)
    }

    private func save(_ item: StoredItem, _ meta: Metadata) throws {
        var item = item
        item.metadata = try JSONEncoder().encode(meta)
        let target = meta.policy == .timed ? timedStorage ?? storage : storage
        try target.put(item, accessibility: .whenUnlockedThisDeviceOnly)
    }

    /// Recorded biometric state of a strict key (nil for other policies / older keys).
    public func biometryState(for keyID: String) throws -> Data? {
        try item(keyID).flatMap(metadata)?.biometryState
    }

    private func markInvalidated(_ item: StoredItem, _ meta: Metadata) throws {
        var meta = meta
        meta.invalidated = true
        try save(item, meta)
    }

    /// Compares one strict key with the current biometric state. Returns true if it
    /// is (now) invalidated. After a major OS update a differing hash is re-recorded
    /// instead (the hash may change across major versions); a real invalidation then
    /// shows up as a signing failure.
    private func checkStrict(_ item: StoredItem, _ meta: Metadata) throws -> Bool {
        guard meta.policy == .biometry else { return false }
        if meta.invalidated == true { return true }
        guard let recorded = meta.biometryState else { return false } // legacy: only on signing failure
        let current = biometry.currentState()
        guard current != recorded else { return false }
        if let os = meta.biometryOS, os != biometry.osMajorVersion, let current {
            var meta = meta
            meta.biometryState = current
            meta.biometryOS = biometry.osMajorVersion
            try save(item, meta)
            return false
        }
        try markInvalidated(item, meta)
        return true
    }

    public func checkInvalidation() throws -> [SSHKey] {
        var newly: [SSHKey] = []
        for item in try items() {
            guard let meta = metadata(item), meta.policy == .biometry, meta.invalidated != true else { continue }
            if try checkStrict(item, meta), var key = decode(item) {
                key.invalidated = true
                newly.append(key)
            }
        }
        return newly.sorted { ($0.created, $0.id) < ($1.created, $1.id) }
    }

    public func list() throws -> [SSHKey] {
        try items().compactMap(decode).sorted { ($0.created, $0.id) < ($1.created, $1.id) }
    }

    public func create(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> SSHKey {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw KeyStoreError.invalidName }
        let (handle, pub) = try backend.generate(policy: policy, algorithm: algorithm)
        let key = SSHKey(id: UUID().uuidString, name: name, policy: policy, created: Date(), algorithm: algorithm, publicKey: pub)
        var meta = Metadata(name: name, policy: policy, created: key.created, algorithm: algorithm, publicKey: pub)
        if policy == .biometry {
            meta.biometryState = biometry.currentState()
            meta.biometryOS = biometry.osMajorVersion
        }
        try save(StoredItem(account: key.id, value: handle, metadata: nil), meta)
        return key
    }

    public func delete(id: String) throws {
        try storage.delete(account: id)
        try timedStorage?.delete(account: id)
    }

    // MARK: software keys (§8.2)

    /// Stored value of a software key: the wrapping key handle and the sealed private bytes.
    struct SoftwareItem: Codable {
        var wrap: Data
        var sealed: SealedSoftwareKey
    }

    /// Generates a software key (private bytes never leave this call unsealed).
    public func createSoftware(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> SSHKey {
        guard SSHKeyAlgorithm.software.contains(algorithm) else { throw KeyStoreError.unsupportedAlgorithm }
        var priv = try SoftwareKey.generate(algorithm)
        defer { priv.wipe() }
        let pub = try SoftwareKey.publicKey(algorithm, privateKey: priv)
        return try storeSoftware(name: name, policy: policy, algorithm: algorithm, privateKey: priv, publicKey: pub)
    }

    /// Stores an imported key, sealed to a new per-key wrapping key carrying `policy`.
    public func importSoftware(name: String, policy: KeyPolicy, key: ImportedKey) throws -> SSHKey {
        guard SSHKeyAlgorithm.software.contains(key.algorithm) else { throw KeyStoreError.unsupportedAlgorithm }
        return try storeSoftware(name: name, policy: policy, algorithm: key.algorithm, privateKey: key.privateKey, publicKey: key.publicKey)
    }

    private func storeSoftware(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm, privateKey: Data,
                               publicKey: SSHPublicKey) throws -> SSHKey {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw KeyStoreError.invalidName }
        let (wrap, wrapPub) = try backend.generateWrappingKey(policy: policy)
        let sealed = try SoftwareKeyVault.seal(privateKey, to: wrapPub, aad: publicKey.blob)
        let key = SSHKey(id: UUID().uuidString, name: name, policy: policy, created: Date(), algorithm: algorithm,
                         publicKey: publicKey.keyData, storage: .software)
        var meta = Metadata(name: name, policy: policy, created: key.created, algorithm: algorithm, publicKey: publicKey.keyData)
        meta.storage = .software
        if policy == .biometry {
            meta.biometryState = biometry.currentState()
            meta.biometryOS = biometry.osMajorVersion
        }
        let value = try JSONEncoder().encode(SoftwareItem(wrap: wrap, sealed: sealed))
        try save(StoredItem(account: key.id, value: value, metadata: nil), meta)
        return key
    }

    /// Decrypts a software key for one operation (the wrapping key's policy
    /// authenticates here) and zeroes the plaintext when `body` returns.
    public func withUnwrappedPrivateKey<T>(keyID: String, context: LAContext?, _ body: (SecretBox) throws -> T) throws -> T {
        guard let item = try item(keyID), let meta = metadata(item) else { throw KeyStoreError.notFound }
        return try withUnwrapped(item, meta, context: context, body)
    }

    private func withUnwrapped<T>(_ item: StoredItem, _ meta: Metadata, context: LAContext?, _ body: (SecretBox) throws -> T) throws -> T {
        guard meta.storage == .software else { throw KeyStoreError.notExportable }
        if meta.policy == .biometry, try checkStrict(item, meta) { throw KeyStoreError.invalidated }
        let stored = try JSONDecoder().decode(SoftwareItem.self, from: item.value)
        let aad = try SSHPublicKey(algorithm: meta.resolvedAlgorithm, keyData: meta.publicKey).blob
        let plain: Data
        do {
            plain = try backend.unwrap(stored.sealed, handle: stored.wrap, aad: aad, context: context)
        } catch {
            // Strict wrapping key refused after Face ID: the key can't be decrypted anymore.
            if meta.policy == .biometry, KeyInvalidation.isInvalidation(error, authenticated: context != nil) {
                try markInvalidated(item, meta)
                throw KeyStoreError.invalidated
            }
            throw error
        }
        let box = SecretBox(plain)
        defer { box.wipe() }
        return try body(box)
    }

    /// OpenSSH private key file (§8.2), optionally passphrase-encrypted
    /// (bcrypt + aes256-ctr). Secure Enclave keys throw `notExportable`.
    public func exportOpenSSH(keyID: String, passphrase: String?, context: LAContext?, rounds: Int = 16) throws -> String {
        guard let item = try item(keyID), let meta = metadata(item) else { throw KeyStoreError.notFound }
        guard meta.storage == .software else { throw KeyStoreError.notExportable }
        return try withUnwrapped(item, meta, context: context) { box in
            try OpenSSHPrivateKey.write(algorithm: meta.resolvedAlgorithm, privateKey: box.bytes, comment: meta.name,
                                        passphrase: passphrase, rounds: rounds)
        }
    }

    /// Strict keys are checked against the current biometric state first, and an
    /// authentication-type refusal after a successful Face ID marks them invalidated.
    public func sign(_ data: Data, keyID: String, context: LAContext?) throws -> Data {
        guard let item = try item(keyID), let meta = metadata(item) else { throw KeyStoreError.notFound }
        if meta.storage == .software {
            return try withUnwrapped(item, meta, context: context) { box in
                try SoftwareKey.sign(meta.resolvedAlgorithm, privateKey: box.bytes, data: data)
            }
        }
        if meta.policy == .biometry, try checkStrict(item, meta) { throw KeyStoreError.invalidated }
        do {
            return try backend.sign(data, handle: item.value, algorithm: meta.resolvedAlgorithm, context: context)
        } catch {
            if meta.policy == .biometry, KeyInvalidation.isInvalidation(error, authenticated: context != nil) {
                try markInvalidated(item, meta)
                throw KeyStoreError.invalidated
            }
            throw error
        }
    }
}
