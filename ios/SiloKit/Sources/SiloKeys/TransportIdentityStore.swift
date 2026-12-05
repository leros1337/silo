import CryptoKit
import Foundation
import Security
import SiloProtocol

/// Phone transport identity in the Secure Enclave (PROTOCOL.md §2).
///
/// Decision: `SecureEnclave.P256.KeyAgreement.PrivateKey` conforms to
/// `HPKEDiffieHellmanPrivateKey` since iOS 17 / macOS 14 (checked in the
/// iOS 27.2 SDK's CryptoKit.swiftinterface:
/// `extension SecureEnclave.P256.KeyAgreement.PrivateKey : HPKEDiffieHellmanPrivateKey`,
/// `@available(iOS 17.0, …)`), so with our iOS 18 deployment target the KEM
/// key can be an SE key used directly as the HPKE recipient. No software
/// fallback is needed on device. Both keys are created without user-presence
/// flags (transport keys, not SSH keys) and with
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so the Notification
/// Service Extension can decrypt pushes while the phone is locked.
///
/// The handles (`dataRepresentation`) are opaque SEP-wrapped blobs bound to this
/// device; they are stored in the shared keychain access group.
public struct SecureEnclaveTransportIdentity: TransportIdentity {
    let kemHandle: Data
    let sigHandle: Data
    public let kemPublicKey: Data
    public let signingPublicKey: Data

    init(kemHandle: Data, sigHandle: Data) throws {
        let kem = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: kemHandle)
        let sig = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: sigHandle)
        self.kemHandle = kemHandle
        self.sigHandle = sigHandle
        kemPublicKey = kem.publicKey.x963Representation
        signingPublicKey = sig.publicKey.x963Representation
    }

    static func generate() throws -> SecureEnclaveTransportIdentity {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], &error)
        else { throw error!.takeRetainedValue() as Error }
        let kem = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let sig = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        return try SecureEnclaveTransportIdentity(kemHandle: kem.dataRepresentation, sigHandle: sig.dataRepresentation)
    }

    public func signRaw(_ message: Data) throws -> Data {
        try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: sigHandle).signature(for: message).rawRepresentation
    }

    public func hpkeOpen(encapsulatedKey: Data, ciphertext: Data, aad: Data, info: Data) throws -> Data {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: kemHandle)
        var r = try HPKE.Recipient(privateKey: key, ciphersuite: EnvelopeCrypto.suite, info: info, encapsulatedKey: encapsulatedKey)
        return try r.open(ciphertext, authenticating: aad)
    }
}

/// Loads or creates the phone's transport identity. Secure Enclave when
/// available, otherwise (simulator, tests) software keys stored with
/// ThisDeviceOnly accessibility.
public struct TransportIdentityStore: Sendable {
    static let account = "transport-identity"

    struct Stored: Codable {
        var type: String // "secure-enclave" | "software"
        var kem: Data
        var sig: Data
    }

    let storage: any SecretStorage
    let preferSecureEnclave: Bool

    public init(storage: any SecretStorage, preferSecureEnclave: Bool = SecureEnclaveSigningBackend.isAvailable) {
        self.storage = storage
        self.preferSecureEnclave = preferSecureEnclave
    }

    public func load() throws -> (any TransportIdentity)? {
        guard let item = try storage.get(account: Self.account) else { return nil }
        let s = try JSONDecoder().decode(Stored.self, from: item.value)
        switch s.type {
        case "secure-enclave": return try SecureEnclaveTransportIdentity(kemHandle: s.kem, sigHandle: s.sig)
        default: return try SoftwareTransportIdentity(kemScalar: s.kem, sigScalar: s.sig)
        }
    }

    public func loadOrCreate() throws -> any TransportIdentity {
        if let existing = try load() { return existing }
        let stored: Stored
        let identity: any TransportIdentity
        if preferSecureEnclave {
            let se = try SecureEnclaveTransportIdentity.generate()
            (stored, identity) = (Stored(type: "secure-enclave", kem: se.kemHandle, sig: se.sigHandle), se)
        } else {
            let sw = SoftwareTransportIdentity.generate()
            (stored, identity) = (Stored(type: "software", kem: sw.kemScalar, sig: sw.sigScalar), sw)
        }
        try storage.put(StoredItem(account: Self.account, value: JSONEncoder().encode(stored), metadata: nil),
                        accessibility: .afterFirstUnlockThisDeviceOnly)
        return identity
    }

    /// Forgets the identity (all desktops must re-pair).
    public func reset() throws { try storage.delete(account: Self.account) }
}
