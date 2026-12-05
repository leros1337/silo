import CryptoKit
import Foundation
import SiloProtocol

/// A software key's private bytes, HPKE-sealed (§8.2) to its wrapping key.
public struct SealedSoftwareKey: Codable, Hashable, Sendable {
    public var enc: Data
    public var ct: Data
}

/// Holds decrypted private key bytes for one operation; `wipe()` zeroes them.
public final class SecretBox: @unchecked Sendable {
    public private(set) var bytes: Data

    init(_ bytes: Data) { self.bytes = bytes }

    public func wipe() { bytes.wipe() }
    deinit { bytes.wipe() }
}

/// HPKE base mode, P-256/HKDF-SHA256/AES-256-GCM, `info = "silo/v1 software key"`.
/// AAD = the key's public blob, binding the ciphertext to its key.
public enum SoftwareKeyVault {
    public static let info = Data("silo/v1 software key".utf8)

    public static func seal(_ privateKey: Data, to wrappingPublicKey: Data, aad: Data) throws -> SealedSoftwareKey {
        let pk = try P256.KeyAgreement.PublicKey(x963Representation: wrappingPublicKey)
        var sender = try HPKE.Sender(recipientKey: pk, ciphersuite: EnvelopeCrypto.suite, info: info)
        let ct = try sender.seal(privateKey, authenticating: aad)
        return SealedSoftwareKey(enc: Data(sender.encapsulatedKey), ct: Data(ct))
    }

    static func open<K: HPKEDiffieHellmanPrivateKey>(_ sealed: SealedSoftwareKey, with key: K, aad: Data) throws -> Data {
        var r = try HPKE.Recipient(privateKey: key, ciphersuite: EnvelopeCrypto.suite, info: info, encapsulatedKey: sealed.enc)
        return try r.open(sealed.ct, authenticating: aad)
    }
}
