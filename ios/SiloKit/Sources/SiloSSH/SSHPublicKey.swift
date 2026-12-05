// Partly forked from Secretive (https://github.com/maxgoedjen/secretive),
// Sources/Packages/Sources/SSHProtocolKit/OpenSSHPublicKeyWriter.swift.
// Copyright (c) 2020 Max Goedjen. MIT License, see ios/THIRD_PARTY_NOTICES.md.
//
// Silo changes: ecdsa-sha2-nistp256 and ssh-mldsa-87 only (RSA, P-384 and
// ML-DSA-65 dropped), a value type around the key bytes instead of a `Secret`
// generic, blob parsing added, MD5 fingerprints and the macOS `Host` comment
// dropped, and an `allowed_signers` line added.

import CryptoKit
import Foundation

/// SSH key algorithms Silo supports (PROTOCOL.md §1, §8). Raw value = SSH wire name.
public enum SSHKeyAlgorithm: String, Codable, Sendable, CaseIterable, Identifiable {
    case ecdsaP256 = "ecdsa-sha2-nistp256"
    /// draft-sfluhrer-ssh-mldsa; Secure Enclave on iOS 26+ only.
    case mldsa87 = "ssh-mldsa-87"

    public var id: String { rawValue }
    public var wireName: String { rawValue }

    public var displayName: String {
        switch self {
        case .ecdsaP256: "P-256 (ECDSA)"
        case .mldsa87: "ML-DSA-87"
        }
    }

    /// Public key size in bytes (x963 point / FIPS 204 pk).
    public var publicKeySize: Int {
        switch self {
        case .ecdsaP256: 65
        case .mldsa87: 2592
        }
    }

    /// Reads the algorithm name (first SSH string) of a key blob.
    public init?(blob: Data) {
        var r = SSHReader(blob)
        guard let name = try? r.readStringUTF8(), let alg = SSHKeyAlgorithm(rawValue: name) else { return nil }
        self = alg
    }
}

public enum SSHKeyType {
    public static let ecdsaP256 = SSHKeyAlgorithm.ecdsaP256.wireName
    public static let curveP256 = "nistp256"
    public static let mldsa87 = SSHKeyAlgorithm.mldsa87.wireName
}

/// An SSH public key: `ecdsa-sha2-nistp256` or `ssh-mldsa-87`.
public struct SSHPublicKey: Hashable, Sendable {
    public let algorithm: SSHKeyAlgorithm
    /// P-256: uncompressed X9.63 point (65 bytes). ML-DSA-87: FIPS 204 public key (2592 bytes).
    public let keyData: Data

    /// P-256 x963 point (only meaningful for `.ecdsaP256`).
    public var x963: Data { keyData }

    public init(x963: Data) throws(SSHWireError) {
        guard x963.count == 65, x963.first == 0x04,
              (try? P256.Signing.PublicKey(x963Representation: x963)) != nil
        else { throw .invalidKey }
        algorithm = .ecdsaP256
        keyData = Data(x963)
    }

    public init(mldsa87 pk: Data) throws(SSHWireError) {
        guard pk.count == SSHKeyAlgorithm.mldsa87.publicKeySize else { throw .invalidKey }
        algorithm = .mldsa87
        keyData = Data(pk)
    }

    public init(algorithm: SSHKeyAlgorithm, keyData: Data) throws(SSHWireError) {
        switch algorithm {
        case .ecdsaP256: try self.init(x963: keyData)
        case .mldsa87: try self.init(mldsa87: keyData)
        }
    }

    /// Parses an SSH public key blob (RFC 5656 §3.1 / draft-sfluhrer-ssh-mldsa).
    public init(blob: Data) throws(SSHWireError) {
        var r = SSHReader(blob)
        let alg = try r.readStringUTF8()
        switch alg {
        case SSHKeyType.ecdsaP256:
            let curve = try r.readString()
            let q = try r.readString()
            try r.ensureAtEnd()
            guard curve == Data(SSHKeyType.curveP256.utf8) else { throw .wrongAlgorithm }
            try self.init(x963: q)
        case SSHKeyType.mldsa87:
            let pk = try r.readString()
            try r.ensureAtEnd()
            try self.init(mldsa87: pk)
        default:
            throw .wrongAlgorithm
        }
    }

    public var blob: Data {
        switch algorithm {
        case .ecdsaP256:
            // string "ecdsa-sha2-nistp256" ‖ string "nistp256" ‖ string Q
            SSHKeyType.ecdsaP256.lengthAndData + SSHKeyType.curveP256.lengthAndData + keyData.lengthAndData
        case .mldsa87:
            // string "ssh-mldsa-87" ‖ string pk
            SSHKeyType.mldsa87.lengthAndData + keyData.lengthAndData
        }
    }

    /// OpenSSH SHA256 fingerprint (`SHA256:` + unpadded base64).
    public var fingerprint: String { SSHFingerprint.sha256(blob) }

    /// CryptoKit P-256 key. Only valid for `.ecdsaP256`.
    public var cryptoKitKey: P256.Signing.PublicKey {
        try! P256.Signing.PublicKey(x963Representation: keyData)
    }

    /// `authorized_keys` / `.pub` line. Spaces in the comment become dashes.
    public func authorizedKeysLine(comment: String?) -> String {
        var parts = [algorithm.wireName, blob.base64EncodedString()]
        if let comment, !comment.isEmpty {
            parts.append(comment.replacingOccurrences(of: " ", with: "-"))
        }
        return parts.joined(separator: " ")
    }

    /// `allowed_signers` line for `gpg.ssh.allowedSignersFile` (git namespace).
    public func allowedSignersLine(principal: String) -> String {
        "\(principal) namespaces=\"git\" \(algorithm.wireName) \(blob.base64EncodedString())"
    }
}

public enum SSHFingerprint {
    /// `SHA256:` + base64(SHA-256(blob)) without padding.
    public static func sha256(_ blob: Data) -> String {
        let b64 = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + b64.replacingOccurrences(of: "=", with: "")
    }
}
