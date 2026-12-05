import CryptoKit
import Foundation

/// A device's transport identity (PROTOCOL.md §2): a KEM key that receives
/// HPKE messages and a signing key that signs every envelope it sends.
///
/// Implementations: `SoftwareTransportIdentity` (tests, simulator, desktop-style
/// keys) and `SecureEnclaveTransportIdentity` in SiloKeys (phone).
public protocol TransportIdentity: Sendable {
    /// KEM public key, X9.63 uncompressed (65 bytes).
    var kemPublicKey: Data { get }
    /// Signing public key, X9.63 uncompressed (65 bytes).
    var signingPublicKey: Data { get }
    /// ECDSA P-256 over SHA-256(message), raw r‖s (64 bytes).
    func signRaw(_ message: Data) throws -> Data
    /// HPKE base-mode open (single message, sequence 0).
    func hpkeOpen(encapsulatedKey: Data, ciphertext: Data, aad: Data, info: Data) throws -> Data
}

extension TransportIdentity {
    public var deviceID: String { DeviceID.from(signingPublicKey: signingPublicKey) }
    /// The public half, as other devices see it. Keys were valid when the identity was built.
    public var peer: Peer { try! Peer(kem: kemPublicKey, sig: signingPublicKey) }
}

/// Public half of a remote device.
public struct Peer: Hashable, Sendable, Codable {
    public let id: String
    public let kem: Data
    public let sig: Data

    public init(kem: Data, sig: Data) throws(EnvelopeError) {
        guard (try? P256.KeyAgreement.PublicKey(x963Representation: kem)) != nil,
              (try? P256.Signing.PublicKey(x963Representation: sig)) != nil,
              kem.count == 65, sig.count == 65
        else { throw .malformed }
        self.kem = kem
        self.sig = sig
        id = DeviceID.from(signingPublicKey: sig)
    }

    public func verify(_ rawRS: Data, for message: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: sig),
              let s = try? P256.Signing.ECDSASignature(rawRepresentation: rawRS)
        else { return false }
        return key.isValidSignature(s, for: message)
    }
}

/// Software P-256 identity. Private scalars are 32 raw bytes.
public struct SoftwareTransportIdentity: TransportIdentity {
    public let kemScalar: Data
    public let sigScalar: Data
    public let kemPublicKey: Data
    public let signingPublicKey: Data

    public init(kemScalar: Data, sigScalar: Data) throws {
        let kem = try P256.KeyAgreement.PrivateKey(rawRepresentation: kemScalar)
        let sig = try P256.Signing.PrivateKey(rawRepresentation: sigScalar)
        self.kemScalar = kemScalar
        self.sigScalar = sigScalar
        kemPublicKey = kem.publicKey.x963Representation
        signingPublicKey = sig.publicKey.x963Representation
    }

    public static func generate() -> SoftwareTransportIdentity {
        try! SoftwareTransportIdentity(kemScalar: P256.KeyAgreement.PrivateKey().rawRepresentation,
                                       sigScalar: P256.Signing.PrivateKey().rawRepresentation)
    }

    public func signRaw(_ message: Data) throws -> Data {
        // CryptoKit hashes `message` with SHA-256 for P-256 — same as Go's SignRaw.
        try P256.Signing.PrivateKey(rawRepresentation: sigScalar).signature(for: message).rawRepresentation
    }

    public func hpkeOpen(encapsulatedKey: Data, ciphertext: Data, aad: Data, info: Data) throws -> Data {
        let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: kemScalar)
        var r = try HPKE.Recipient(privateKey: key, ciphersuite: EnvelopeCrypto.suite, info: info, encapsulatedKey: encapsulatedKey)
        return try r.open(ciphertext, authenticating: aad)
    }
}
