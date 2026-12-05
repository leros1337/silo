// Partly forked from Secretive (https://github.com/maxgoedjen/secretive),
// Sources/Packages/Sources/SSHProtocolKit/OpenSSHSignatureWriter.swift.
// Copyright (c) 2020 Max Goedjen. MIT License, see ios/THIRD_PARTY_NOTICES.md.
//
// Silo changes: P-256 and ML-DSA-87 only (RSA dropped). Secretive wraps both
// `ecdsaSignature` and `mldsaSignature` in one more SSH `string` because it
// builds an agent reply; Silo's wire format (PROTOCOL.md §8, §8.1) is the bare
// signature blob, so that outer length is gone. Parsing and verification added.

import CryptoKit
import Foundation

public enum SSHSignature {
    public static let mldsa87SignatureSize = 4627

    /// SSH mpint from fixed-width unsigned big-endian bytes: minimal, with a
    /// leading 0x00 when the high bit is set; zero is the empty string.
    public static func mpint(_ bytes: Data) -> Data {
        guard let first = bytes.firstIndex(where: { $0 != 0 }) else { return Data() }
        let trimmed = Data(bytes[first...])
        return trimmed.first! >= 0x80 ? Data([0]) + trimmed : trimmed
    }

    /// ECDSA: string "ecdsa-sha2-nistp256" ‖ string( mpint r ‖ mpint s ).
    public static func blob(rawRS: Data) throws(SSHWireError) -> Data {
        guard rawRS.count == 64 else { throw .invalidSignature }
        let raw = Data(rawRS) // re-base indices
        let inner = mpint(raw[0 ..< 32]).lengthAndData + mpint(raw[32 ..< 64]).lengthAndData
        return SSHKeyType.ecdsaP256.lengthAndData + inner.lengthAndData
    }

    /// Blob from the algorithm's native signature: raw r‖s (P-256) or the
    /// FIPS 204 signature (ML-DSA-87: string "ssh-mldsa-87" ‖ string sig).
    public static func blob(algorithm: SSHKeyAlgorithm, signature: Data) throws(SSHWireError) -> Data {
        switch algorithm {
        case .ecdsaP256:
            return try blob(rawRS: signature)
        case .mldsa87:
            guard signature.count == mldsa87SignatureSize else { throw .invalidSignature }
            return SSHKeyType.mldsa87.lengthAndData + Data(signature).lengthAndData
        }
    }

    /// Inverse of `blob(rawRS:)`: returns the 64-byte raw r‖s.
    public static func rawRS(fromBlob blob: Data) throws(SSHWireError) -> Data {
        try signature(fromBlob: blob, algorithm: .ecdsaP256)
    }

    /// Inverse of `blob(algorithm:signature:)`.
    public static func signature(fromBlob blob: Data, algorithm: SSHKeyAlgorithm) throws(SSHWireError) -> Data {
        var r = SSHReader(blob)
        guard try r.readString() == Data(algorithm.wireName.utf8) else { throw .wrongAlgorithm }
        let inner = try r.readString()
        try r.ensureAtEnd()
        switch algorithm {
        case .ecdsaP256:
            var ir = SSHReader(inner)
            let rb = try ir.readString()
            let sb = try ir.readString()
            try ir.ensureAtEnd()
            return try fixed32(rb) + fixed32(sb)
        case .mldsa87:
            guard inner.count == mldsa87SignatureSize else { throw .invalidSignature }
            return inner
        }
    }

    private static func fixed32(_ mp: Data) throws(SSHWireError) -> Data {
        guard let first = mp.firstIndex(where: { $0 != 0 }) else { return Data(count: 32) }
        let v = mp[first...]
        guard v.count <= 32 else { throw .invalidSignature }
        return Data(count: 32 - v.count) + v
    }

    /// Verifies an SSH signature blob over `data`: ECDSA P-256 over SHA-256(data),
    /// or pure ML-DSA-87 over `data` with an empty context (needs iOS/macOS 26).
    public static func verify(blob: Data, data: Data, key: SSHPublicKey) throws -> Bool {
        let sig = try signature(fromBlob: blob, algorithm: key.algorithm)
        switch key.algorithm {
        case .ecdsaP256:
            return key.cryptoKitKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: sig), for: data)
        case .mldsa87:
            guard #available(iOS 26, macOS 26, *) else { throw SSHWireError.unsupportedAlgorithm }
            return try MLDSA87.PublicKey(rawRepresentation: key.keyData).isValidSignature(sig, for: data)
        }
    }
}
