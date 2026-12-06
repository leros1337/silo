import CryptoKit
import Foundation
import Testing
@testable import SiloSSH

@Suite("SSH encodings (ssh.json vectors)")
struct SSHWireTests {
    let vectors: [String: Any]
    init() throws { vectors = try Vectors.json("ssh.json") }

    @Test func publicKeyBlobAndFingerprint() throws {
        for name in ["key", "host_key"] {
            let v = vectors[name] as! [String: String]
            let priv = try P256.Signing.PrivateKey(rawRepresentation: b64u(v["priv"]!))
            #expect(priv.publicKey.x963Representation == b64u(v["x963"]!))
            let key = try SSHPublicKey(x963: b64u(v["x963"]!))
            #expect(key.blob == b64u(v["blob"]!))
            #expect(key.fingerprint == v["fingerprint"]!)
            #expect(SSHFingerprint.sha256(b64u(v["blob"]!)) == v["fingerprint"]!)
            // Round trip through the blob parser.
            #expect(try SSHPublicKey(blob: key.blob) == key)
        }
    }

    @Test func rejectsMalformedKeyBlobs() throws {
        let blob = b64u((vectors["key"] as! [String: String])["blob"]!)
        #expect(throws: SSHWireError.self) { try SSHPublicKey(blob: blob.dropLast()) }
        #expect(throws: SSHWireError.self) { try SSHPublicKey(blob: blob + Data([0])) }
        var wrongAlg = Data("ssh-ed25519".lengthAndData)
        wrongAlg.append(Data("nistp256".lengthAndData))
        wrongAlg.append(Data(repeating: 4, count: 65).lengthAndData)
        #expect(throws: SSHWireError.self) { try SSHPublicKey(blob: wrongAlg) }
        #expect(throws: SSHWireError.self) { try SSHPublicKey(x963: Data(repeating: 4, count: 64)) }
        #expect(throws: SSHWireError.self) { try SSHPublicKey(blob: Data()) }
    }

    @Test func signatureBlobs() throws {
        for case let v as [String: String] in vectors["signatures"] as! [Any] {
            let raw = b64u(v["raw_rs"]!)
            #expect(try SSHSignature.blob(rawRS: raw) == b64u(v["blob"]!))
            #expect(try SSHSignature.rawRS(fromBlob: b64u(v["blob"]!)) == raw)
        }
    }

    @Test func mpintEncoding() {
        #expect(SSHSignature.mpint(Data([0, 0, 0])) == Data())
        #expect(SSHSignature.mpint(Data([0, 0x7f])) == Data([0x7f]))
        #expect(SSHSignature.mpint(Data([0, 0x80])) == Data([0, 0x80]))
        #expect(SSHSignature.mpint(Data([0x80, 1])) == Data([0, 0x80, 1]))
    }

    /// CryptoKit's `signature(for: Data)` hashes with SHA-256 — the same as Go's
    /// `SignRaw`, which signs SHA-256(msg). Verify via the digest API.
    @Test func cryptoKitSignsSHA256OfMessage() throws {
        let v = vectors["key"] as! [String: String]
        let priv = try P256.Signing.PrivateKey(rawRepresentation: b64u(v["priv"]!))
        let data = Data("hello silo".utf8)
        let sig = try priv.signature(for: data)
        #expect(priv.publicKey.isValidSignature(sig, for: SHA256.hash(data: data)))
        let blob = try SSHSignature.blob(rawRS: sig.rawRepresentation)
        let key = try SSHPublicKey(x963: b64u(v["x963"]!))
        #expect(try SSHSignature.verify(blob: blob, data: data, key: key))
        #expect(try !SSHSignature.verify(blob: blob, data: data + Data([1]), key: key))
    }

    @Test func authorizedKeysAndAllowedSigners() throws {
        let v = vectors["key"] as! [String: String]
        let key = try SSHPublicKey(x963: b64u(v["x963"]!))
        let b64 = b64u(v["blob"]!).base64EncodedString()
        #expect(key.authorizedKeysLine(comment: "GitHub@silo") == "ecdsa-sha2-nistp256 \(b64) GitHub@silo")
        #expect(key.authorizedKeysLine(comment: "two words") == "ecdsa-sha2-nistp256 \(b64) two-words")
        #expect(key.authorizedKeysLine(comment: nil) == "ecdsa-sha2-nistp256 \(b64)")
        #expect(key.allowedSignersLine(principal: "alice@example.com")
            == "alice@example.com namespaces=\"git\" ecdsa-sha2-nistp256 \(b64)")
    }

    @Test func readerBounds() throws {
        var r = SSHReader(Data([0, 0, 0, 5, 1, 2]))
        #expect(throws: SSHWireError.self) { try r.readString() }
        var huge = SSHReader(Data([0xff, 0xff, 0xff, 0xff, 1]))
        #expect(throws: SSHWireError.self) { try huge.readString() }
        var ok = SSHReader(Data([0, 0, 0, 1, 9, 7]))
        #expect(try ok.readString() == Data([9]))
        #expect(try ok.readByte() == 7)
        #expect(ok.isAtEnd)
        #expect(throws: SSHWireError.self) { try ok.readByte() }
    }
}
