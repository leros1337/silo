// Partly forked from Secretive (https://github.com/maxgoedjen/secretive),
// Sources/Packages/Sources/SSHProtocolKit/OpenSSHSignatureWriter.swift.
// Copyright (c) 2020 Max Goedjen. MIT License, see ios/THIRD_PARTY_NOTICES.md.
//
// Silo changes: ECDSA P-256/384/521, Ed25519 and ML-DSA-87 (RSA dropped). Secretive wraps both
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

    /// ECDSA P-256: string "ecdsa-sha2-nistp256" ‖ string( mpint r ‖ mpint s ).
    public static func blob(rawRS: Data) throws(SSHWireError) -> Data {
        try blob(algorithm: .ecdsaP256, signature: rawRS)
    }

    /// Raw r‖s width (both halves) for ECDSA algorithms.
    static func ecdsaHalf(_ a: SSHKeyAlgorithm) -> Int? {
        switch a {
        case .ecdsaP256: 32
        case .ecdsaP384: 48
        case .ecdsaP521: 66
        default: nil
        }
    }

    /// Blob from the algorithm's native signature: raw r‖s (P-256) or the
    /// FIPS 204 signature (ML-DSA-87: string "ssh-mldsa-87" ‖ string sig).
    public static func blob(algorithm: SSHKeyAlgorithm, signature: Data) throws(SSHWireError) -> Data {
        if let half = ecdsaHalf(algorithm) {
            guard signature.count == 2 * half else { throw .invalidSignature }
            let raw = Data(signature) // re-base indices
            let inner = mpint(raw[0 ..< half]).lengthAndData + mpint(raw[half ..< 2 * half]).lengthAndData
            return algorithm.wireName.lengthAndData + inner.lengthAndData
        }
        let size = algorithm == .ed25519 ? 64 : mldsa87SignatureSize
        guard signature.count == size else { throw .invalidSignature }
        return algorithm.wireName.lengthAndData + Data(signature).lengthAndData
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
        if let half = ecdsaHalf(algorithm) {
            var ir = SSHReader(inner)
            let rb = try ir.readString()
            let sb = try ir.readString()
            try ir.ensureAtEnd()
            return try fixed(rb, half) + fixed(sb, half)
        }
        guard inner.count == (algorithm == .ed25519 ? 64 : mldsa87SignatureSize) else { throw .invalidSignature }
        return inner
    }

    /// mpint → fixed-width unsigned big-endian.
    static func fixed(_ mp: Data, _ width: Int) throws(SSHWireError) -> Data {
        guard let first = mp.firstIndex(where: { $0 != 0 }) else { return Data(count: width) }
        let v = mp[first...]
        guard v.count <= width else { throw .invalidSignature }
        return Data(count: width - v.count) + v
    }

    /// Verifies an SSH signature blob over `data`: ECDSA over SHA-256/384/512(data)
    /// per curve, Ed25519 over `data`, or pure ML-DSA-87 over `data` with an empty
    /// context (needs iOS/macOS 26).
    public static func verify(blob: Data, data: Data, key: SSHPublicKey) throws -> Bool {
        let sig = try signature(fromBlob: blob, algorithm: key.algorithm)
        switch key.algorithm {
        case .ecdsaP256:
            return key.cryptoKitKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: sig), for: data)
        case .ecdsaP384:
            return try P384.Signing.PublicKey(x963Representation: key.keyData)
                .isValidSignature(try P384.Signing.ECDSASignature(rawRepresentation: sig), for: data)
        case .ecdsaP521:
            return try P521.Signing.PublicKey(x963Representation: key.keyData)
                .isValidSignature(try P521.Signing.ECDSASignature(rawRepresentation: sig), for: data)
        case .ed25519:
            return try Curve25519.Signing.PublicKey(rawRepresentation: key.keyData).isValidSignature(sig, for: data)
        case .mldsa87:
            guard #available(iOS 26, macOS 26, *) else { throw SSHWireError.unsupportedAlgorithm }
            return try MLDSA87.PublicKey(rawRepresentation: key.keyData).isValidSignature(sig, for: data)
        }
    }
}
