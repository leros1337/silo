import CryptoKit
import Foundation
import Testing
@testable import SiloSSH

@Suite("ssh-mldsa-87 encodings (§8.1)")
struct MLDSAWireTests {
    let pk = Data((0 ..< 2592).map { UInt8(truncatingIfNeeded: $0 &* 7) })
    let sig = Data((0 ..< 4627).map { UInt8(truncatingIfNeeded: $0 &* 13) })

    @Test func publicKeyBlob() throws {
        let key = try SSHPublicKey(mldsa87: pk)
        #expect(key.algorithm == .mldsa87)
        #expect(key.blob == "ssh-mldsa-87".lengthAndData + pk.lengthAndData)
        #expect(try SSHPublicKey(blob: key.blob) == key)
        #expect(key.fingerprint == SSHFingerprint.sha256(key.blob))
        #expect(SSHKeyAlgorithm(blob: key.blob) == .mldsa87)
        let b64 = key.blob.base64EncodedString()
        #expect(key.authorizedKeysLine(comment: "PQ key") == "ssh-mldsa-87 \(b64) PQ-key")
        #expect(key.allowedSignersLine(principal: "a@b") == "a@b namespaces=\"git\" ssh-mldsa-87 \(b64)")
    }

    @Test func rejectsWrongSizes() {
        #expect(throws: SSHWireError.invalidKey) { try SSHPublicKey(mldsa87: pk.dropLast()) }
        #expect(throws: SSHWireError.invalidKey) { try SSHPublicKey(blob: "ssh-mldsa-87".lengthAndData + Data(count: 65).lengthAndData) }
        #expect(throws: SSHWireError.invalidSignature) { try SSHSignature.blob(algorithm: .mldsa87, signature: sig.dropLast()) }
        #expect(throws: SSHWireError.wrongAlgorithm) { try SSHPublicKey(blob: "ssh-mldsa-65".lengthAndData + pk.lengthAndData) }
    }

    /// Bare §8 blob: string alg ‖ string sig — no extra outer length (Secretive adds one for agent replies).
    @Test func signatureBlob() throws {
        let blob = try SSHSignature.blob(algorithm: .mldsa87, signature: sig)
        #expect(blob == "ssh-mldsa-87".lengthAndData + sig.lengthAndData)
        #expect(blob.prefix(4) == Data([0, 0, 0, 12]))
        #expect(try SSHSignature.signature(fromBlob: blob, algorithm: .mldsa87) == sig)
        #expect(throws: SSHWireError.wrongAlgorithm) { try SSHSignature.signature(fromBlob: blob, algorithm: .ecdsaP256) }
        #expect(throws: SSHWireError.trailingBytes) { try SSHSignature.signature(fromBlob: blob + Data([0]), algorithm: .mldsa87) }
    }

    @Test func algorithmDetection() throws {
        let p256 = try SSHPublicKey(x963: P256.Signing.PrivateKey().publicKey.x963Representation)
        #expect(SSHKeyAlgorithm(blob: p256.blob) == .ecdsaP256)
        #expect(SSHKeyAlgorithm(blob: Data([1, 2])) == nil)
        #expect(SSHKeyAlgorithm.mldsa87.displayName == "ML-DSA-87")
        #expect(SSHKeyAlgorithm.ecdsaP256.displayName == "P-256 (ECDSA)")
    }

    @Test func signAndVerifyWithCryptoKit() throws {
        guard #available(macOS 26, iOS 26, *) else { return }
        let priv = try MLDSA87.PrivateKey()
        let key = try SSHPublicKey(mldsa87: priv.publicKey.rawRepresentation)
        let data = Data("SSHSIG pq".utf8)
        let raw = try priv.signature(for: data)
        #expect(raw.count == 4627)
        let blob = try SSHSignature.blob(algorithm: .mldsa87, signature: raw)
        #expect(try SSHSignature.verify(blob: blob, data: data, key: key))
        #expect(try !SSHSignature.verify(blob: blob, data: data + Data([1]), key: key))
        // Seed round trip rebuilds the same key.
        let again = try MLDSA87.PrivateKey(seedRepresentation: priv.seedRepresentation, publicKey: nil)
        #expect(again.publicKey.rawRepresentation == priv.publicKey.rawRepresentation)
    }

    @Test func crossAlgorithmVerifyFails() throws {
        let p256 = try SSHPublicKey(x963: P256.Signing.PrivateKey().publicKey.x963Representation)
        let blob = try SSHSignature.blob(algorithm: .mldsa87, signature: sig)
        #expect(throws: SSHWireError.wrongAlgorithm) { try SSHSignature.verify(blob: blob, data: Data(), key: p256) }
    }
}
