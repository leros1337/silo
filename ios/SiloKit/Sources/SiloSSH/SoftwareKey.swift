import CryptoKit
import Foundation

public enum SoftwareKeyError: Error, Equatable, Sendable {
    /// Not a software key algorithm (ML-DSA keys live in the Secure Enclave only).
    case unsupportedAlgorithm
    case invalidPrivateKey
}

/// Software (extractable) SSH keys (§8.2). The private key is handled as raw
/// bytes: the Ed25519 seed (32) or the ECDSA scalar, big-endian, curve size
/// (32 / 48 / 66). Callers zero these bytes after use.
public enum SoftwareKey {
    public static func generate(_ alg: SSHKeyAlgorithm) throws(SoftwareKeyError) -> Data {
        switch alg {
        case .ed25519: Curve25519.Signing.PrivateKey().rawRepresentation
        case .ecdsaP256: P256.Signing.PrivateKey().rawRepresentation
        case .ecdsaP384: P384.Signing.PrivateKey().rawRepresentation
        case .ecdsaP521: P521.Signing.PrivateKey().rawRepresentation
        case .mldsa87: throw .unsupportedAlgorithm
        }
    }

    public static func publicKey(_ alg: SSHKeyAlgorithm, privateKey: Data) throws(SoftwareKeyError) -> SSHPublicKey {
        do {
            let raw: Data = switch alg {
            case .ed25519: try Curve25519.Signing.PrivateKey(rawRepresentation: privateKey).publicKey.rawRepresentation
            case .ecdsaP256: try P256.Signing.PrivateKey(rawRepresentation: privateKey).publicKey.x963Representation
            case .ecdsaP384: try P384.Signing.PrivateKey(rawRepresentation: privateKey).publicKey.x963Representation
            case .ecdsaP521: try P521.Signing.PrivateKey(rawRepresentation: privateKey).publicKey.x963Representation
            case .mldsa87: throw SoftwareKeyError.unsupportedAlgorithm
            }
            return try SSHPublicKey(algorithm: alg, keyData: raw)
        } catch let e as SoftwareKeyError {
            throw e
        } catch {
            throw .invalidPrivateKey
        }
    }

    /// Native signature: Ed25519 (64) over `data`, or ECDSA raw r‖s over
    /// SHA-256/384/512(`data`) per curve (CryptoKit picks the matching hash).
    public static func sign(_ alg: SSHKeyAlgorithm, privateKey: Data, data: Data) throws -> Data {
        switch alg {
        case .ed25519: try Curve25519.Signing.PrivateKey(rawRepresentation: privateKey).signature(for: data)
        case .ecdsaP256: try P256.Signing.PrivateKey(rawRepresentation: privateKey).signature(for: data).rawRepresentation
        case .ecdsaP384: try P384.Signing.PrivateKey(rawRepresentation: privateKey).signature(for: data).rawRepresentation
        case .ecdsaP521: try P521.Signing.PrivateKey(rawRepresentation: privateKey).signature(for: data).rawRepresentation
        case .mldsa87: throw SoftwareKeyError.unsupportedAlgorithm
        }
    }
}
