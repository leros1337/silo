// SecureEnclaveSigningBackend is adapted from Secretive's
// Sources/Packages/Sources/SecureEnclaveSecretKit/SecureEnclaveStore.swift
// (create / sign paths, including its ML-DSA branches:
// `SecureEnclave.MLDSA87.PrivateKey(accessControl:)` to create,
// `(dataRepresentation:authenticationContext:)` + `signature(for:)` to sign).
// Copyright (c) 2020 Max Goedjen. MIT License, see ios/THIRD_PARTY_NOTICES.md.
//
// Silo changes: P-256 and ML-DSA-87 only (ML-DSA-65 dropped), availability
// gated on iOS 26 instead of macOS 26, Silo's two policies instead of
// Secretive's AuthenticationRequirement, no macOS distributed notifications,
// key material handling split from keychain storage.

import CryptoKit
import Foundation
import LocalAuthentication
import Security
import SiloProtocol
import SiloSSH

public enum SigningBackendError: Error, Equatable, Sendable {
    /// ML-DSA-87 needs iOS 26 / macOS 26.
    case algorithmUnavailable
}

extension SSHKeyAlgorithm {
    /// Algorithms this OS can create and use. ML-DSA-87 needs iOS 26+.
    public static var supported: [SSHKeyAlgorithm] {
        if #available(iOS 26, macOS 26, *) { [.ecdsaP256, .mldsa87] } else { [.ecdsaP256] }
    }
}

/// Creates signing keys and signs with them. `handle` is what gets stored: an
/// SE `dataRepresentation` (opaque, device-bound blob — not key material) or,
/// for the software backend, the raw P-256 scalar / ML-DSA-87 seed.
///
/// `sign` returns the algorithm's native signature: raw r‖s over SHA-256(data)
/// for P-256, the 4627-byte pure ML-DSA-87 signature over `data` (empty context).
public protocol SigningKeyBackend: Sendable {
    var isHardwareBacked: Bool { get }
    func generate(policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> (handle: Data, publicKey: Data)
    func sign(_ data: Data, handle: Data, algorithm: SSHKeyAlgorithm, context: LAContext?) throws -> Data

    /// §8.2: a per-key P-256 key-agreement key carrying the key's policy, that
    /// software keys are HPKE-sealed to. Returns (handle, x963 public key).
    func generateWrappingKey(policy: KeyPolicy) throws -> (handle: Data, publicKey: Data)
    /// Opens a sealed software key (the policy's authentication happens here).
    func unwrap(_ sealed: SealedSoftwareKey, handle: Data, aad: Data, context: LAContext?) throws -> Data
}

extension SigningKeyBackend {
    public func generateWrappingKey(policy: KeyPolicy) throws -> (handle: Data, publicKey: Data) {
        throw SigningBackendError.algorithmUnavailable
    }
    public func unwrap(_ sealed: SealedSoftwareKey, handle: Data, aad: Data, context: LAContext?) throws -> Data {
        throw SigningBackendError.algorithmUnavailable
    }
}

/// Software keys: simulator (no Secure Enclave) and tests.
public struct SoftwareSigningBackend: SigningKeyBackend {
    public init() {}
    public var isHardwareBacked: Bool { false }

    public func generate(policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> (handle: Data, publicKey: Data) {
        switch algorithm {
        case .ecdsaP256:
            let k = P256.Signing.PrivateKey()
            return (k.rawRepresentation, k.publicKey.x963Representation)
        case .mldsa87:
            guard #available(iOS 26, macOS 26, *) else { throw SigningBackendError.algorithmUnavailable }
            let k = try MLDSA87.PrivateKey()
            return (k.seedRepresentation, k.publicKey.rawRepresentation)
        default:
            throw SigningBackendError.algorithmUnavailable // software algorithms use the vault
        }
    }

    public func generateWrappingKey(policy: KeyPolicy) throws -> (handle: Data, publicKey: Data) {
        let k = P256.KeyAgreement.PrivateKey()
        return (k.rawRepresentation, k.publicKey.x963Representation)
    }

    public func unwrap(_ sealed: SealedSoftwareKey, handle: Data, aad: Data, context: LAContext?) throws -> Data {
        try SoftwareKeyVault.open(sealed, with: P256.KeyAgreement.PrivateKey(rawRepresentation: handle), aad: aad)
    }

    public func sign(_ data: Data, handle: Data, algorithm: SSHKeyAlgorithm, context: LAContext?) throws -> Data {
        switch algorithm {
        case .ecdsaP256:
            return try P256.Signing.PrivateKey(rawRepresentation: handle).signature(for: data).rawRepresentation
        case .mldsa87:
            guard #available(iOS 26, macOS 26, *) else { throw SigningBackendError.algorithmUnavailable }
            return try MLDSA87.PrivateKey(seedRepresentation: handle, publicKey: nil).signature(for: data)
        default:
            throw SigningBackendError.algorithmUnavailable
        }
    }
}

/// Secure Enclave keys. The private key never leaves the SEP.
public struct SecureEnclaveSigningBackend: SigningKeyBackend {
    public init() {}
    public var isHardwareBacked: Bool { true }

    /// Same for both algorithms (§4.4):
    /// `user_presence` → [.privateKeyUsage, .userPresence] (Face ID / Touch ID or passcode;
    /// survives enrolment changes).
    /// `biometry` → [.privateKeyUsage, .biometryCurrentSet] (Face ID / Touch ID with the
    /// currently enrolled set; re-enrolling invalidates the key, by design).
    /// `presence` → [.privateKeyUsage] (only "device unlocked" via the accessibility class).
    /// `timed` → the same: the notification extension can't show Face ID, so the app
    /// asks for it instead of the Secure Enclave (§4.4.1).
    static func flags(for policy: KeyPolicy) -> SecAccessControlCreateFlags {
        switch policy {
        case .userPresence: [.privateKeyUsage, .userPresence]
        case .biometry: [.privateKeyUsage, .biometryCurrentSet]
        case .presence, .timed: [.privateKeyUsage]
        }
    }

    public func generate(policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> (handle: Data, publicKey: Data) {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, Self.flags(for: policy), &error)
        else { throw error!.takeRetainedValue() as Error }
        switch algorithm {
        case .ecdsaP256:
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
            return (key.dataRepresentation, key.publicKey.x963Representation)
        case .mldsa87:
            guard #available(iOS 26, macOS 26, *) else { throw SigningBackendError.algorithmUnavailable }
            let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access)
            return (key.dataRepresentation, key.publicKey.rawRepresentation)
        default:
            throw SigningBackendError.algorithmUnavailable // software algorithms use the vault
        }
    }

    /// Secure Enclave P-256 key-agreement key with the policy's access control
    /// (same flags as SE signing keys, WhenUnlockedThisDeviceOnly).
    public func generateWrappingKey(policy: KeyPolicy) throws -> (handle: Data, publicKey: Data) {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, Self.flags(for: policy), &error)
        else { throw error!.takeRetainedValue() as Error }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        return (key.dataRepresentation, key.publicKey.x963Representation)
    }

    public func unwrap(_ sealed: SealedSoftwareKey, handle: Data, aad: Data, context: LAContext?) throws -> Data {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle, authenticationContext: context)
        return try SoftwareKeyVault.open(sealed, with: key, aad: aad)
    }

    /// For `biometry` keys pass an evaluated LAContext; the SE enforces the access control.
    public func sign(_ data: Data, handle: Data, algorithm: SSHKeyAlgorithm, context: LAContext?) throws -> Data {
        switch algorithm {
        case .ecdsaP256:
            let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle, authenticationContext: context)
            return try key.signature(for: data).rawRepresentation
        case .mldsa87:
            guard #available(iOS 26, macOS 26, *) else { throw SigningBackendError.algorithmUnavailable }
            let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: handle, authenticationContext: context)
            return try key.signature(for: data)
        default:
            throw SigningBackendError.algorithmUnavailable
        }
    }

    /// Secure Enclave usable here (false on the simulator and on Macs without one).
    public static var isAvailable: Bool {
        #if targetEnvironment(simulator)
        false
        #else
        SecureEnclave.isAvailable
        #endif
    }
}
