import CryptoKit
import Foundation
import Testing
import SiloSSH
@testable import SiloProtocol

/// Cross-language vectors: Go → Swift (`envelope.json`) and Swift → Go (`envelope_swift.json`).
@Suite("Envelope vectors")
struct EnvelopeVectorTests {
    static func identities(_ file: [String: Any]) throws -> [String: SoftwareTransportIdentity] {
        var out: [String: SoftwareTransportIdentity] = [:]
        for (name, raw) in file["devices"] as! [String: [String: String]] {
            let id = try SoftwareTransportIdentity(kemScalar: Base64URL.decode(raw["kem_priv"]!),
                                                   sigScalar: Base64URL.decode(raw["sig_priv"]!))
            #expect(Base64URL.encode(id.kemPublicKey) == raw["kem_pub"], "\(name) kem_pub")
            #expect(Base64URL.encode(id.signingPublicKey) == raw["sig_pub"], "\(name) sig_pub")
            #expect(id.deviceID == raw["id"], "\(name) id")
            #expect(try DeviceID.from(signingPublicKey: Base64URL.decode(raw["sig_pub"]!)) == raw["id"])
            out[name] = id
        }
        return out
    }

    static func check(_ file: [String: Any]) throws {
        #expect(file["hpke_info"] as? String == EnvelopeCrypto.info)
        let ids = try identities(file)
        let cases = file["cases"] as! [[String: Any]]
        #expect(!cases.isEmpty)
        for c in cases {
            let name = c["name"] as! String
            let envJSON = try JSONSerialization.data(withJSONObject: c["envelope"]!)
            let env = try JSONDecoder().decode(Envelope.self, from: envJSON)
            #expect(env.header == c["header"] as? String, "\(name) header")
            #expect(env.signatureInput == c["sig_input"] as? String, "\(name) sig_input")
            let recipient = ids[c["recipient"] as! String]!
            let sender = ids[c["sender"] as! String]!
            let now = (c["now"] as! NSNumber).int64Value
            let pt = try EnvelopeCrypto.open(env, as: recipient, from: sender.peer, now: now, replay: ReplayCache())
            #expect(String(decoding: pt, as: UTF8.self) == c["plaintext"] as? String, "\(name) plaintext")
            // Envelope JSON re-encodes to the same fields.
            let back = try JSONDecoder().decode(Envelope.self, from: JSONEncoder.silo.encode(env))
            #expect(back == env)
        }
    }

    @Test func goVectorsOpenInSwift() throws {
        let file = try Vectors.json("envelope.json")
        try Self.check(file)
        // The sign_request plaintext decodes as a SignRequest.
        let c = (file["cases"] as! [[String: Any]])[0]
        let req = try JSONDecoder().decode(SignRequest.self, from: Data((c["plaintext"] as! String).utf8))
        #expect(req.key.data == (try Base64URL.decode("AAAA")))
        #expect(req.data.data == Data([1, 2, 3]))
        #expect(req.expires == 1_764_800_060)
        #expect(req.ctx == nil && req.reply == nil)
    }

    /// Swift → Go. `SILO_WRITE_VECTORS=1 swift test` (re)writes proto/vectors/envelope_swift.json;
    /// the file is then checked like the Go vectors whenever it exists.
    @Test func swiftVectors() throws {
        let url = Vectors.directory.appendingPathComponent("envelope_swift.json")
        if ProcessInfo.processInfo.environment["SILO_WRITE_VECTORS"] == "1" {
            try SwiftVectorWriter.generate().write(to: url)
        }
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let file = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        try Self.check(file)
        // pair_confirm: new PhoneRecord shape (no apns fields) with a verifying grant.
        let pairCase = (file["cases"] as! [[String: Any]]).first { $0["name"] as? String == "pair_confirm phone->desktop" }!
        let pairJSON = Data((pairCase["plaintext"] as! String).utf8)
        let pairObj = try JSONSerialization.jsonObject(with: pairJSON) as! [String: Any]
        #expect(Set((pairObj["phone"] as! [String: Any]).keys) == ["id", "name", "kem", "sig"])
        let pc = try JSONDecoder().decode(PairConfirm.self, from: pairJSON)
        #expect(pc.secret.data == Data(repeating: 0x5A, count: 32))
        #expect(pc.grant?.verify(phoneSigningKey: pc.phone.sig.data) == true)
        // The approved sign_response carries a real SSH signature over the ssh.json "sshsig git" data.
        let ssh = try Vectors.json("ssh.json")
        let key = try SSHPublicKey(blob: Base64URL.decode((ssh["key"] as! [String: String])["blob"]!))
        let data = try Base64URL.decode(((ssh["data"] as! [[String: Any]])[0])["data"] as! String)
        let resp = (file["cases"] as! [[String: Any]]).first { $0["name"] as? String == "sign_response phone->desktop" }!
        let decoded = try JSONDecoder().decode(SignResponse.self, from: Data((resp["plaintext"] as! String).utf8))
        #expect(decoded.status == .approved)
        #expect(try SSHSignature.verify(blob: decoded.signature!.data, data: data, key: key))
    }
}

/// Builds `envelope_swift.json` with the same schema and identities as `envelope.json`.
enum SwiftVectorWriter {
    static func generate() throws -> Data {
        let go = try Vectors.json("envelope.json")
        let devices = go["devices"] as! [String: [String: String]]
        let ids = try EnvelopeVectorTests.identities(go)
        let desktop = ids["desktop"]!, phone = ids["phone"]!
        let now: Int64 = 1_764_800_000

        let ssh = try Vectors.json("ssh.json")
        let sshKey = ssh["key"] as! [String: String]
        let signer = try P256.Signing.PrivateKey(rawRepresentation: Base64URL.decode(sshKey["priv"]!))
        let gitData = try Base64URL.decode(((ssh["data"] as! [[String: Any]])[0])["data"] as! String)
        let sigBlob = try SSHSignature.blob(rawRS: signer.signature(for: gitData).rawRepresentation)

        let approved = try JSONEncoder.silo.encode(SignResponse.approved(signature: sigBlob))
        let pair = PairConfirm(
            // Deliberately low-entropy ("ZZZZ…") so secret scanners don't flag the vector.
            secret: B64(Data(repeating: 0x5A, count: 32)),
            phone: PhoneRecord(id: phone.deviceID, name: "Test iPhone",
                               kem: B64(phone.kemPublicKey), sig: B64(phone.signingPublicKey)),
            keys: [KeyRecord(name: "GitHub", blob: B64(try Base64URL.decode(sshKey["blob"]!)), policy: "biometry")],
            // §6.5 push grant for the desktop, signed by the phone vector identity.
            grant: try Grant.sign(phone: phone, desktopID: desktop.deviceID, iat: now))
        let pairJSON = try JSONEncoder.silo.encode(pair)

        func mk(_ name: String, kind: EnvelopeKind, id: String, pt: Data) throws -> [String: Any] {
            let env = try EnvelopeCrypto.seal(pt, kind: kind, id: id, from: phone, to: desktop.peer, now: now)
            return [
                "name": name, "sender": "phone", "recipient": "desktop", "now": now,
                "header": env.header, "sig_input": env.signatureInput,
                "plaintext": String(decoding: pt, as: UTF8.self),
                "envelope": try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(env)),
            ]
        }
        let file: [String: Any] = [
            "description": "Silo v1 envelope vectors sealed by the Swift implementation (CryptoKit). Same identities as envelope.json. Open each envelope as <recipient> at time <now>. The approved signature is over ssh.json data[0] (\"sshsig git\") with ssh.json key.",
            "hpke_info": EnvelopeCrypto.info,
            "suite": go["suite"] as! String,
            "devices": devices,
            "cases": [
                try mk("sign_response phone->desktop", kind: .signResponse, id: "AAECAwQFBgcICQoLDA0ODw", pt: approved),
                try mk("pair_confirm phone->desktop", kind: .pairConfirm, id: "EBESExQVFhcYGRobHB0eHw", pt: pairJSON),
            ],
        ]
        return try JSONSerialization.data(withJSONObject: file, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    }
}
