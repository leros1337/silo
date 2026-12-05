import CryptoKit
import Foundation
import Security
import Testing
@testable import SiloSSH

@Suite("bcrypt_pbkdf and AES-256-CTR")
struct KDFTests {
    /// Golden vectors from OpenBSD's reference implementation (as used by x/crypto).
    @Test func bcryptPBKDFGolden() throws {
        #expect(try BcryptPBKDF.key(password: Data("password".utf8), salt: Data("salt".utf8), rounds: 12, keyLength: 32)
            == Data([0x1a, 0xe4, 0x2c, 0x05, 0xd4, 0x87, 0xbc, 0x02, 0xf6, 0x49, 0x21, 0xa4, 0xeb, 0xe4, 0xea, 0x93,
                     0xbc, 0xac, 0xfe, 0x13, 0x5f, 0xda, 0x99, 0x97, 0x4c, 0x06, 0xb7, 0xb0, 0x1f, 0xae, 0x14, 0x9a]))
        #expect(try BcryptPBKDF.key(password: Data("passwordy\0PASSWORD\0".utf8), salt: Data("salty\0SALT\0".utf8), rounds: 3, keyLength: 32)
            == Data([0x7f, 0x31, 0x0b, 0xd3, 0xe7, 0x8c, 0x32, 0x80, 0xc5, 0x9c, 0xe4, 0x59, 0x52, 0x11, 0xa2, 0x92,
                     0x8e, 0x8d, 0x4e, 0xc7, 0x44, 0xc1, 0xed, 0x2e, 0xfc, 0x9f, 0x76, 0x4e, 0x33, 0x88, 0xe0, 0xad]))
        // Non-ASCII password, 88-byte output (3 blocks, interleaved).
        let k = try BcryptPBKDF.key(password: Data("секретное слово".utf8), salt: Data("посолить немножко".utf8), rounds: 8, keyLength: 88)
        #expect(k == Data([
            0x8d, 0xf4, 0x3f, 0xc6, 0xfe, 0x13, 0x1f, 0xc4, 0x7f, 0x0c, 0x9e, 0x39, 0x22, 0x4b, 0xd9, 0x4c, 0x70, 0xb6,
            0xfc, 0xc8, 0xee, 0x81, 0x35, 0xfa, 0xdd, 0xf6, 0x11, 0x56, 0xe6, 0xcb, 0x27, 0x33, 0xea, 0x76, 0x5f, 0x31,
            0x5a, 0x3e, 0x1e, 0x4a, 0xfc, 0x35, 0xbf, 0x86, 0x87, 0xd1, 0x89, 0x25, 0x4c, 0x1e, 0x05, 0xa6, 0xfe, 0x80,
            0xc0, 0x61, 0x7f, 0x91, 0x83, 0xd6, 0x72, 0x60, 0xd6, 0xa1, 0x15, 0xc6, 0xc9, 0x4e, 0x36, 0x03, 0xe2, 0x30,
            0x3f, 0xbb, 0x43, 0xa7, 0x6a, 0x64, 0x52, 0x3f, 0xfd, 0xa6, 0x86, 0xb1, 0xd4, 0x51, 0x85, 0x43,
        ]))
    }

    @Test func bcryptHashGolden() {
        let pass = Data((0 ..< 64).map { UInt8($0) }), salt = Data((0 ..< 64).map { UInt8($0 + 64) })
        #expect(BcryptPBKDF.bcryptHash(sha2pass: pass, sha2salt: salt) == Data([
            0x87, 0x90, 0x48, 0x70, 0xee, 0xf9, 0xde, 0xdd, 0xf8, 0xe7, 0x61, 0x1a, 0x14, 0x01, 0x06, 0xe6,
            0xaa, 0xf1, 0xa3, 0x63, 0xd9, 0xa2, 0xc5, 0x04, 0xdb, 0x35, 0x64, 0x43, 0x72, 0x1e, 0xb5, 0x55]))
    }

    @Test func bcryptPBKDFRejectsBadInput() {
        #expect(throws: (any Error).self) { try BcryptPBKDF.key(password: Data(), salt: Data([1]), rounds: 1, keyLength: 32) }
        #expect(throws: (any Error).self) { try BcryptPBKDF.key(password: Data([1]), salt: Data(), rounds: 1, keyLength: 32) }
        #expect(throws: (any Error).self) { try BcryptPBKDF.key(password: Data([1]), salt: Data([1]), rounds: 0, keyLength: 32) }
    }

    /// NIST SP 800-38A F.5.5 (CTR-AES256.Encrypt), first block.
    @Test func aes256CTR() throws {
        let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        let iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        let pt = hex("6bc1bee22e409f96e93d7e117393172a")
        let ct = try AESCTR.crypt(pt, key: key, iv: iv)
        #expect(ct == hex("601ec313775789a5b7a7f504bbf3d228"))
        #expect(try AESCTR.crypt(ct, key: key, iv: iv) == pt)
    }
}

func hex(_ s: String) -> Data {
    var d = Data(); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); d.append(UInt8(s[i ..< j], radix: 16)!); i = j }
    return d
}

@Suite("Software keys (software_keys.json, §8.2)")
struct SoftwareKeyVectorTests {
    let file: [String: Any]
    init() throws { file = try Vectors.json("software_keys.json") }
    var keys: [[String: Any]] { file["keys"] as! [[String: Any]] }
    var openssh: [[String: Any]] { file["openssh"] as! [[String: Any]] }

    @Test func seedKeysRebuildAndGoSignaturesVerify() throws {
        #expect(Set(keys.map { $0["type"] as! String }) == ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"])
        for k in keys {
            let alg = try #require(SSHKeyAlgorithm(rawValue: k["type"] as! String))
            let priv = b64u(k["private"] as! String)
            let pub = try SoftwareKey.publicKey(alg, privateKey: priv)
            #expect(pub.blob == b64u(k["blob"] as! String), "\(alg)")
            #expect(pub.fingerprint == k["fingerprint"] as? String, "\(alg)")
            #expect(try SSHPublicKey(blob: pub.blob) == pub)
            for s in k["signatures"] as! [[String: Any]] {
                let data = b64u(s["data"] as! String)
                #expect(try SSHSignature.verify(blob: b64u(s["sig_blob"] as! String), data: data, key: pub), "\(alg) \(s["name"]!)")
                // Swift signatures over the same data verify too.
                let mine = try SSHSignature.blob(algorithm: alg, signature: SoftwareKey.sign(alg, privateKey: priv, data: data))
                #expect(try SSHSignature.verify(blob: mine, data: data, key: pub))
                #expect(try !SSHSignature.verify(blob: mine, data: data + Data([0]), key: pub))
            }
            if let pem = k["pkcs8_pem"] as? String {
                let imported = try PrivateKeyImport.parse(pem, passphrase: nil)
                #expect(imported.algorithm == alg && imported.publicKey == pub && imported.privateKey == priv)
            }
        }
    }

    /// CryptoKit's `signature(for:)` hashes with SHA-256 / SHA-384 / SHA-512 per curve (§8.2).
    @Test func ecdsaHashMatchesCurve() throws {
        let data = Data("curve hash".utf8)
        let p384 = P384.Signing.PrivateKey()
        #expect(p384.publicKey.isValidSignature(try p384.signature(for: data), for: SHA384.hash(data: data)))
        let p521 = P521.Signing.PrivateKey()
        #expect(p521.publicKey.isValidSignature(try p521.signature(for: data), for: SHA512.hash(data: data)))
        let p256 = P256.Signing.PrivateKey()
        #expect(p256.publicKey.isValidSignature(try p256.signature(for: data), for: SHA256.hash(data: data)))
    }

    @Test func importsSSHKeygenFiles() throws {
        #expect(openssh.count == 4)
        for o in openssh {
            let alg = try #require(SSHKeyAlgorithm(rawValue: o["type"] as! String))
            let blob = b64u(o["blob"] as! String)
            let plain = try OpenSSHPrivateKey.parse(o["unencrypted"] as! String, passphrase: nil)
            #expect(plain.algorithm == alg && plain.publicKey.blob == blob, "\(alg) unencrypted")
            #expect(plain.publicKey.fingerprint == o["fingerprint"] as? String)
            #expect(try SoftwareKey.publicKey(alg, privateKey: plain.privateKey).blob == blob, "private matches public")
            #expect(!plain.comment.isEmpty)
            let enc = o["encrypted"] as! String
            #expect(OpenSSHPrivateKey.isEncrypted(enc) && !OpenSSHPrivateKey.isEncrypted(o["unencrypted"] as! String))
            #expect(throws: OpenSSHKeyError.passphraseRequired) { try OpenSSHPrivateKey.parse(enc, passphrase: nil) }
            let opened = try OpenSSHPrivateKey.parse(enc, passphrase: o["passphrase"] as? String)
            #expect(opened.publicKey.blob == blob && opened.privateKey == plain.privateKey, "\(alg) encrypted")
        }
    }

    @Test func wrongPassphrase() throws {
        let enc = openssh[0]["encrypted"] as! String
        #expect(throws: OpenSSHKeyError.wrongPassphrase) { try OpenSSHPrivateKey.parse(enc, passphrase: "not it") }
    }
}

@Suite("OpenSSH private key format: errors and export")
struct OpenSSHFormatTests {
    func armor(_ body: Data, _ prefix: String? = "OPENSSH") -> String {
        PEMArmor.begin(prefix) + "\n" + body.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed])
            + "\n" + PEMArmor.end(prefix) + "\n"
    }

    /// A throwaway RSA key made at runtime (PKCS#1 DER from the Security framework).
    func runtimeRSA() throws -> Data {
        var error: Unmanaged<CFError>?
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error),
              let der = SecKeyCopyExternalRepresentation(key, &error) as Data? else { throw error!.takeRetainedValue() as Error }
        return der
    }

    /// A minimal unencrypted container around an `ssh-rsa` private section.
    var rsaKey: String {
        var pub = "ssh-rsa".lengthAndData
        pub += Data([1, 0, 1]).lengthAndData + Data(repeating: 0xc3, count: 64).lengthAndData
        var priv = Data([1, 2, 3, 4, 1, 2, 3, 4])
        priv += "ssh-rsa".lengthAndData + Data(repeating: 7, count: 40).lengthAndData + "c".lengthAndData
        while priv.count % 8 != 0 { priv.append(UInt8(priv.count % 8)) }
        var body = Data("openssh-key-v1\0".utf8)
        body += "none".lengthAndData + "none".lengthAndData + Data().lengthAndData
        body += Data([0, 0, 0, 1]) + pub.lengthAndData + priv.lengthAndData
        return armor(body)
    }

    @Test func rejectsRSAAndJunk() throws {
        #expect(throws: OpenSSHKeyError.unsupportedKeyType("ssh-rsa")) { try PrivateKeyImport.parse(rsaKey, passphrase: nil) }
        let rsa = try runtimeRSA()
        #expect(throws: OpenSSHKeyError.unsupportedKeyType("ssh-rsa")) { try PrivateKeyImport.parse(armor(rsa, "RSA"), passphrase: nil) }
        // PKCS#8 wrapping of the same key: AlgorithmIdentifier rsaEncryption.
        var pkcs8 = Data([0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00])
        pkcs8 = Data([0x02, 0x01, 0x00]) + pkcs8 + Data([0x04, 0x82, UInt8(rsa.count >> 8), UInt8(rsa.count & 0xff)]) + rsa
        pkcs8 = Data([0x30, 0x82, UInt8(pkcs8.count >> 8), UInt8(pkcs8.count & 0xff)]) + pkcs8
        #expect(throws: OpenSSHKeyError.unsupportedKeyType("ssh-rsa")) { try PrivateKeyImport.parse(armor(pkcs8, nil), passphrase: nil) }
        #expect(throws: OpenSSHKeyError.notAKey) { try PrivateKeyImport.parse("hello world", passphrase: nil) }
        #expect(throws: OpenSSHKeyError.corrupt) { try PrivateKeyImport.parse(armor(Data("openssh-key-v1\0garbage".utf8)), passphrase: nil) }
        #expect(throws: OpenSSHKeyError.corrupt) { try PrivateKeyImport.parse(armor(Data("not-openssh".utf8)), passphrase: nil) }
        #expect(throws: OpenSSHKeyError.notAKey) {
            try PrivateKeyImport.parse(PEMArmor.begin("OPENSSH") + "\n!!!\n" + PEMArmor.end("OPENSSH"), passphrase: nil)
        }
    }

    @Test(arguments: [SSHKeyAlgorithm.ed25519, .ecdsaP256, .ecdsaP384, .ecdsaP521])
    func exportRoundTrip(alg: SSHKeyAlgorithm) throws {
        let priv = try SoftwareKey.generate(alg)
        let pub = try SoftwareKey.publicKey(alg, privateKey: priv)
        let plain = try OpenSSHPrivateKey.write(algorithm: alg, privateKey: priv, comment: "roundtrip", passphrase: nil)
        #expect(plain.hasPrefix(PEMArmor.begin("OPENSSH") + "\n") && plain.hasSuffix(PEMArmor.end("OPENSSH") + "\n"))
        #expect(plain.split(separator: "\n").dropFirst().dropLast().allSatisfy { $0.count <= 70 }, "ssh-keygen wraps at 70")
        let back = try OpenSSHPrivateKey.parse(plain, passphrase: nil)
        #expect(back.publicKey == pub && back.privateKey == priv && back.comment == "roundtrip")

        let enc = try OpenSSHPrivateKey.write(algorithm: alg, privateKey: priv, comment: "roundtrip", passphrase: "pw", rounds: 2)
        #expect(OpenSSHPrivateKey.isEncrypted(enc))
        #expect(throws: OpenSSHKeyError.wrongPassphrase) { try OpenSSHPrivateKey.parse(enc, passphrase: "nope") }
        let opened = try OpenSSHPrivateKey.parse(enc, passphrase: "pw")
        #expect(opened.publicKey == pub && opened.privateKey == priv)
    }

    @Test func exportUsesSSHKeygenDefaults() throws {
        let priv = try SoftwareKey.generate(.ed25519)
        let enc = try OpenSSHPrivateKey.write(algorithm: .ed25519, privateKey: priv, comment: "", passphrase: "pw")
        let h = try OpenSSHPrivateKey.header(enc)
        #expect(h.cipher == "aes256-ctr" && h.kdf == "bcrypt" && h.rounds == 16 && h.salt.count == 16)
    }

    @Test func softwareAlgorithms() {
        #expect(SSHKeyAlgorithm.software == [.ed25519, .ecdsaP256, .ecdsaP384, .ecdsaP521])
        #expect(SSHKeyAlgorithm.ed25519.displayName == "Ed25519")
        #expect(SSHKeyAlgorithm.ecdsaP384.publicKeySize == 97 && SSHKeyAlgorithm.ecdsaP521.publicKeySize == 133)
    }

    /// `SILO_WRITE_VECTORS=1 swift test` writes proto/vectors/openssh_swift.json:
    /// Swift-exported OpenSSH keys (plain and with the vector passphrase) for Go's x/crypto/ssh.
    @Test func swiftOpenSSHVectors() throws {
        let url = Vectors.directory.appendingPathComponent("openssh_swift.json")
        if ProcessInfo.processInfo.environment["SILO_WRITE_VECTORS"] == "1" {
            var entries: [[String: Any]] = []
            for alg in SSHKeyAlgorithm.software {
                let priv = try SoftwareKey.generate(alg)
                let pub = try SoftwareKey.publicKey(alg, privateKey: priv)
                entries.append([
                    "type": alg.wireName,
                    "generator": "Silo iOS SiloSSH OpenSSHPrivateKey.write",
                    "unencrypted": try OpenSSHPrivateKey.write(algorithm: alg, privateKey: priv, comment: "silo swift vector", passphrase: nil),
                    "encrypted": try OpenSSHPrivateKey.write(algorithm: alg, privateKey: priv, comment: "silo swift vector", passphrase: "silo-test-vector-passphrase"),
                    "passphrase": "silo-test-vector-passphrase",
                    "blob": b64uEncode(pub.blob),
                    "fingerprint": pub.fingerprint,
                ])
            }
            let out: [String: Any] = [
                "description": "OpenSSH private keys (PROTOCOL.key) exported by the Silo iOS app (§8.2): unencrypted, and bcrypt (16 rounds, 16-byte salt) + aes256-ctr with passphrase 'silo-test-vector-passphrase'. Parse with x/crypto/ssh; 'blob' is the expected public key.",
                "warning": "THROWAWAY TEST KEYS. Public on purpose. Never use them for anything real.",
                "openssh": entries,
            ]
            try JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]).write(to: url)
        }
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let f = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        for o in f["openssh"] as! [[String: Any]] {
            let blob = b64u(o["blob"] as! String)
            #expect(try OpenSSHPrivateKey.parse(o["unencrypted"] as! String, passphrase: nil).publicKey.blob == blob)
            #expect(try OpenSSHPrivateKey.parse(o["encrypted"] as! String, passphrase: o["passphrase"] as? String).publicKey.blob == blob)
        }
    }
}
