import CryptoKit
import Foundation
import Testing
@testable import SiloSSH

func b64uEncode(_ d: Data) -> String {
    d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

/// Cross-language ML-DSA-87 vectors: Go → Swift (`mldsa.json`), Swift → Go (`mldsa_swift.json`).
@Suite("ML-DSA-87 vectors")
struct MLDSAVectorTests {
    static func check(_ v: [String: Any]) throws {
        guard #available(macOS 26, iOS 26, *) else { return }
        #expect(v["algorithm"] as? String == "ssh-mldsa-87")
        #expect(v["public_key_size"] as? Int == 2592)
        #expect(v["signature_size"] as? Int == 4627)
        let k = v["key"] as! [String: String]
        // Rebuild the private key from the seed.
        let priv = try MLDSA87.PrivateKey(seedRepresentation: b64u(k["seed"]!), publicKey: nil)
        #expect(priv.publicKey.rawRepresentation == b64u(k["pk"]!))
        let key = try SSHPublicKey(mldsa87: priv.publicKey.rawRepresentation)
        #expect(key.blob == b64u(k["blob"]!))
        #expect(key.fingerprint == k["fingerprint"])
        #expect(try SSHPublicKey(blob: b64u(k["blob"]!)) == key)

        let sigs = v["signatures"] as! [[String: Any]]
        #expect(!sigs.isEmpty)
        for s in sigs {
            let name = s["name"] as! String
            let data = b64u(s["data"] as! String)
            let blob = b64u(s["sig_blob"] as! String)
            #expect(try SSHSignature.verify(blob: blob, data: data, key: key), "\(name)")
            let expected = s["expected"] as! [String: Any]
            switch DataClassifier.classify(data) {
            case let .sshsig(info):
                #expect(expected["kind"] as? String == "sshsig" && info.namespace == expected["namespace"] as? String, "\(name)")
            case let .userAuth(ua):
                #expect(expected["kind"] as? String == "userauth", "\(name)")
                #expect(ua.user == expected["user"] as? String && ua.key == b64u(expected["key"] as! String), "\(name)")
                #expect(ua.algorithm == "ssh-mldsa-87", "\(name)")
            case .pam:
                #expect(expected["kind"] as? String == "pam", "\(name)")
            case .unknown:
                #expect(expected["kind"] as? String == "unknown", "\(name)")
            }
        }

        let negative = v["negative"] as! [[String: Any]]
        #expect(!negative.isEmpty)
        for n in negative {
            let name = n["name"] as! String
            let ok: Bool
            do {
                let nk = try SSHPublicKey(blob: b64u(n["key_blob"] as! String))
                ok = try SSHSignature.verify(blob: b64u(n["sig_blob"] as! String), data: b64u(n["data"] as! String), key: nk)
            } catch {
                ok = false
            }
            #expect(!ok, "negative case accepted: \(name)")
        }
    }

    @Test func goVectorsVerifyInSwift() throws {
        let url = Vectors.directory.appendingPathComponent("mldsa.json")
        try #require(FileManager.default.fileExists(atPath: url.path), "proto/vectors/mldsa.json missing")
        try Self.check(Vectors.json("mldsa.json"))
    }

    /// `SILO_WRITE_VECTORS=1 swift test` (re)writes proto/vectors/mldsa_swift.json:
    /// same schema, same seed and data, signatures made by CryptoKit.
    @Test func swiftVectors() throws {
        guard #available(macOS 26, iOS 26, *) else { return }
        let out = Vectors.directory.appendingPathComponent("mldsa_swift.json")
        if ProcessInfo.processInfo.environment["SILO_WRITE_VECTORS"] == "1" {
            try Self.generate().write(to: out)
        }
        guard FileManager.default.fileExists(atPath: out.path) else { return }
        try Self.check(JSONSerialization.jsonObject(with: Data(contentsOf: out)) as! [String: Any])
    }

    @available(macOS 26, iOS 26, *)
    static func generate() throws -> Data {
        var go = try Vectors.json("mldsa.json")
        let k = go["key"] as! [String: String]
        let priv = try MLDSA87.PrivateKey(seedRepresentation: b64u(k["seed"]!), publicKey: nil)
        let keyBlob = try SSHPublicKey(mldsa87: priv.publicKey.rawRepresentation).blob
        var sigs: [[String: Any]] = []
        for var s in go["signatures"] as! [[String: Any]] {
            let data = b64u(s["data"] as! String)
            s["sig_blob"] = b64uEncode(try SSHSignature.blob(algorithm: .mldsa87, signature: priv.signature(for: data)))
            sigs.append(s)
        }
        let first = sigs[0]
        var tampered = b64u(first["sig_blob"] as! String)
        tampered[tampered.count - 1] ^= 0x01
        var shortPK = Data("ssh-mldsa-87".lengthAndData)
        shortPK += priv.publicKey.rawRepresentation.dropLast().lengthAndData
        go["description"] = "Silo ssh-mldsa-87 vectors made by the Swift implementation (CryptoKit MLDSA87). Same seed and data as mldsa.json; signatures are hedged (randomized) pure ML-DSA-87 over data, empty context. Every negative case must be rejected."
        go["signatures"] = sigs
        go["negative"] = [
            ["name": "tampered signature", "key_blob": b64uEncode(keyBlob), "data": first["data"]!,
             "sig_blob": b64uEncode(tampered), "reason": "one bit of the signature flipped"],
            ["name": "wrong-length public key", "key_blob": b64uEncode(shortPK), "data": first["data"]!,
             "sig_blob": first["sig_blob"]!, "reason": "pk is 2591 bytes; the blob must be rejected before verifying"],
        ]
        return try JSONSerialization.data(withJSONObject: go, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    }
}
