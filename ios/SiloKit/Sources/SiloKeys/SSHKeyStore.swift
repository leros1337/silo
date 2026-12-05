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

    public init(id: String, name: String, policy: KeyPolicy, created: Date,
                algorithm: SSHKeyAlgorithm = .ecdsaP256, publicKey: Data) {
        self.id = id; self.name = name; self.policy = policy; self.created = created
        self.algorithm = algorithm; self.publicKey = publicKey
    }

    /// Validated when the key was created / loaded.
    public var sshPublicKey: SSHPublicKey { try! SSHPublicKey(algorithm: algorithm, keyData: publicKey) }
    public var blob: Data { sshPublicKey.blob }
    public var fingerprint: String { sshPublicKey.fingerprint }
    /// Entry for `pair_confirm` / `phone_update`.
    public var record: KeyRecord { KeyRecord(name: name, blob: B64(blob), policy: policy.rawValue) }
    /// `.pub` / authorized_keys line with a "name@silo" comment.
    public var authorizedKeysLine: String { sshPublicKey.authorizedKeysLine(comment: "\(name)@silo") }
}

public enum KeyStoreError: Error, Equatable, Sendable {
    case notFound
    case invalidName
    case corrupt
}

public protocol SSHKeyStore: Sendable {
    var isHardwareBacked: Bool { get }
    func list() throws -> [SSHKey]
    func create(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> SSHKey
    func delete(id: String) throws
    /// Native signature (P-256 raw r‖s over SHA-256(data); ML-DSA-87 over data).
    /// `context` is an (optionally pre-evaluated) LAContext.
    func sign(_ data: Data, keyID: String, context: LAContext?) throws -> Data
}

extension SSHKeyStore {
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

        var resolvedAlgorithm: SSHKeyAlgorithm { algorithm ?? .ecdsaP256 }
    }

    let storage: any SecretStorage
    let backend: any SigningKeyBackend

    public init(storage: any SecretStorage, backend: any SigningKeyBackend) {
        self.storage = storage
        self.backend = backend
    }

    public var isHardwareBacked: Bool { backend.isHardwareBacked }

    private func decode(_ item: StoredItem) -> SSHKey? {
        guard let m = item.metadata, let meta = try? JSONDecoder().decode(Metadata.self, from: m),
              (try? SSHPublicKey(algorithm: meta.resolvedAlgorithm, keyData: meta.publicKey)) != nil
        else { return nil }
        return SSHKey(id: item.account, name: meta.name, policy: meta.policy, created: meta.created,
                      algorithm: meta.resolvedAlgorithm, publicKey: meta.publicKey)
    }

    public func list() throws -> [SSHKey] {
        try storage.all().compactMap(decode).sorted { ($0.created, $0.id) < ($1.created, $1.id) }
    }

    public func create(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> SSHKey {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw KeyStoreError.invalidName }
        let (handle, pub) = try backend.generate(policy: policy, algorithm: algorithm)
        let key = SSHKey(id: UUID().uuidString, name: name, policy: policy, created: Date(), algorithm: algorithm, publicKey: pub)
        let meta = try JSONEncoder().encode(Metadata(name: name, policy: policy, created: key.created, algorithm: algorithm, publicKey: pub))
        try storage.put(StoredItem(account: key.id, value: handle, metadata: meta), accessibility: .whenUnlockedThisDeviceOnly)
        return key
    }

    public func delete(id: String) throws { try storage.delete(account: id) }

    public func sign(_ data: Data, keyID: String, context: LAContext?) throws -> Data {
        guard let item = try storage.get(account: keyID), let key = decode(item) else { throw KeyStoreError.notFound }
        return try backend.sign(data, handle: item.value, algorithm: key.algorithm, context: context)
    }
}
