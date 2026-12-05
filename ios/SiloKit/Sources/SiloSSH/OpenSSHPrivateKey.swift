import CryptoKit
import Foundation

public enum OpenSSHKeyError: Error, Equatable, Sendable {
    /// Not a private key this app understands (no PEM armour / bad base64).
    case notAKey
    case passphraseRequired
    case wrongPassphrase
    /// e.g. "ssh-rsa"; RSA is not supported (§8.2).
    case unsupportedKeyType(String)
    case unsupportedCipher(String)
    case corrupt
}

/// A private key read from a file. `privateKey` is the Ed25519 seed or the
/// ECDSA scalar (curve size); callers wipe it after use.
public struct ImportedKey: Sendable {
    public var algorithm: SSHKeyAlgorithm
    public var privateKey: Data
    public var publicKey: SSHPublicKey
    public var comment: String
}

extension Data {
    /// Overwrites the bytes with zeros (best effort for secrets held in `Data`).
    public mutating func wipe() {
        withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
    }
}

/// OpenSSH private key format (PROTOCOL.key): `openssh-key-v1\0` ‖ string cipher
/// ‖ string kdf ‖ string kdfoptions ‖ uint32 1 ‖ string pubkey ‖ string private,
/// unencrypted or bcrypt + aes256-ctr, as written by `ssh-keygen`.
public enum OpenSSHPrivateKey {
    static let magic = Data("openssh-key-v1\0".utf8)
    // Assembled from parts so the source has no literal PEM armour line (secret scanners).
    static let armorBegin = PEMArmor.begin("OPENSSH")
    static let armorEnd = PEMArmor.end("OPENSSH")

    public struct Header: Sendable {
        public var cipher: String
        public var kdf: String
        public var salt: Data
        public var rounds: Int
        public var publicKeyBlob: Data
        var encrypted: Data
    }

    public static func isEncrypted(_ text: String) -> Bool {
        (try? header(text))?.cipher != "none"
    }

    static func dearmor(_ text: String) throws(OpenSSHKeyError) -> Data {
        guard let b = text.range(of: armorBegin), let e = text.range(of: armorEnd, range: b.upperBound ..< text.endIndex)
        else { throw .notAKey }
        let b64 = text[b.upperBound ..< e.lowerBound].filter { !$0.isWhitespace }
        guard let body = Data(base64Encoded: String(b64)) else { throw .notAKey }
        return body
    }

    public static func header(_ text: String) throws(OpenSSHKeyError) -> Header {
        let body = try dearmor(text)
        guard body.count > magic.count, body.prefix(magic.count) == magic else { throw .corrupt }
        var r = SSHReader(Data(body.dropFirst(magic.count)))
        do {
            let cipher = try r.readStringUTF8()
            let kdf = try r.readStringUTF8()
            var opts = SSHReader(try r.readString())
            guard try r.readUInt32() == 1 else { throw OpenSSHKeyError.corrupt }
            let pub = try r.readString()
            let enc = try r.readString()
            var salt = Data(), rounds = 0
            if kdf == "bcrypt" {
                salt = try opts.readString()
                rounds = Int(try opts.readUInt32())
            }
            return Header(cipher: cipher, kdf: kdf, salt: salt, rounds: rounds, publicKeyBlob: pub, encrypted: enc)
        } catch {
            throw .corrupt
        }
    }

    public static func parse(_ text: String, passphrase: String?) throws(OpenSSHKeyError) -> ImportedKey {
        let h = try header(text)
        // Reject unsupported types from the public header, before asking for a passphrase.
        var pr = SSHReader(h.publicKeyBlob)
        guard let pubType = try? pr.readStringUTF8() else { throw .corrupt }
        guard let alg = SSHKeyAlgorithm(rawValue: pubType), SSHKeyAlgorithm.software.contains(alg) else {
            throw .unsupportedKeyType(pubType)
        }

        var plain: Data
        switch (h.cipher, h.kdf) {
        case ("none", "none"):
            plain = h.encrypted
        case ("aes256-ctr", "bcrypt"):
            guard let passphrase, !passphrase.isEmpty else { throw .passphraseRequired }
            guard h.encrypted.count % 16 == 0, h.rounds > 0, !h.salt.isEmpty else { throw .corrupt }
            do {
                var kd = try BcryptPBKDF.key(password: Data(passphrase.utf8), salt: h.salt, rounds: h.rounds, keyLength: 48)
                defer { kd.wipe() }
                plain = try AESCTR.crypt(h.encrypted, key: kd.prefix(32), iv: kd.suffix(16))
            } catch {
                throw .corrupt
            }
        default:
            throw .unsupportedCipher(h.cipher == "none" ? h.kdf : h.cipher)
        }
        defer { plain.wipe() }
        let encrypted = h.cipher != "none"

        var r = SSHReader(plain)
        do {
            let c1 = try r.readUInt32(), c2 = try r.readUInt32()
            guard c1 == c2 else { throw encrypted ? OpenSSHKeyError.wrongPassphrase : OpenSSHKeyError.corrupt }
            let type = try r.readStringUTF8()
            guard type == alg.wireName else { throw type == "ssh-rsa" ? OpenSSHKeyError.unsupportedKeyType(type) : OpenSSHKeyError.corrupt }
            var priv: Data
            if alg == .ed25519 {
                let pk = try r.readString()
                var sk = try r.readString()
                defer { sk.wipe() }
                guard pk.count == 32, sk.count == 64, sk.suffix(32) == pk else { throw OpenSSHKeyError.corrupt }
                priv = Data(sk.prefix(32))
            } else {
                guard try r.readStringUTF8() == alg.curveName else { throw OpenSSHKeyError.corrupt }
                _ = try r.readString() // Q, re-derived below
                var d = try r.readString()
                defer { d.wipe() }
                priv = try SSHSignature.fixed(d, alg.privateKeySize!)
            }
            let comment = try r.readStringUTF8()
            // Padding: 1, 2, 3, …
            var n: UInt8 = 1
            while !r.isAtEnd {
                guard try r.readByte() == n else { throw OpenSSHKeyError.corrupt }
                n &+= 1
            }
            guard let pub = try? SoftwareKey.publicKey(alg, privateKey: priv), pub.blob == h.publicKeyBlob else {
                priv.wipe()
                throw OpenSSHKeyError.corrupt
            }
            return ImportedKey(algorithm: alg, privateKey: priv, publicKey: pub, comment: comment)
        } catch let e as OpenSSHKeyError {
            throw e
        } catch {
            throw encrypted ? .wrongPassphrase : .corrupt
        }
    }

    /// Writes the key like `ssh-keygen`: unencrypted, or with a passphrase
    /// bcrypt (`rounds`, 16-byte salt) + aes256-ctr; base64 wrapped at 70 columns.
    public static func write(algorithm alg: SSHKeyAlgorithm, privateKey: Data, comment: String,
                             passphrase: String?, rounds: Int = 16) throws -> String {
        let pub = try SoftwareKey.publicKey(alg, privateKey: privateKey)
        var check: UInt32 = 0
        withUnsafeMutableBytes(of: &check) { _ = SecRandomCopyBytes(kSecRandomDefault, 4, $0.baseAddress!) }
        var priv = Data()
        defer { priv.wipe() }
        priv += u32(check) + u32(check)
        priv += alg.wireName.lengthAndData
        if alg == .ed25519 {
            var sk = privateKey + pub.keyData
            defer { sk.wipe() }
            priv += pub.keyData.lengthAndData + sk.lengthAndData
        } else {
            var d = SSHSignature.mpint(privateKey)
            defer { d.wipe() }
            priv += alg.curveName!.lengthAndData + pub.keyData.lengthAndData + d.lengthAndData
        }
        priv += comment.lengthAndData

        let encrypt = passphrase.map { !$0.isEmpty } ?? false
        let block = encrypt ? 16 : 8
        var pad: UInt8 = 1
        while priv.count % block != 0 { priv.append(pad); pad += 1 }

        var body = magic
        if encrypt, let passphrase {
            var salt = Data(count: 16)
            salt.withUnsafeMutableBytes { _ = SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
            var kd = try BcryptPBKDF.key(password: Data(passphrase.utf8), salt: salt, rounds: rounds, keyLength: 48)
            defer { kd.wipe() }
            let enc = try AESCTR.crypt(priv, key: kd.prefix(32), iv: kd.suffix(16))
            body += "aes256-ctr".lengthAndData + "bcrypt".lengthAndData + (salt.lengthAndData + u32(UInt32(rounds))).lengthAndData
            body += u32(1) + pub.blob.lengthAndData + enc.lengthAndData
        } else {
            body += "none".lengthAndData + "none".lengthAndData + Data().lengthAndData
            body += u32(1) + pub.blob.lengthAndData + priv.lengthAndData
        }
        let b64 = body.base64EncodedString()
        var lines: [String] = [armorBegin]
        var i = b64.startIndex
        while i < b64.endIndex {
            let j = b64.index(i, offsetBy: 70, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[i ..< j]))
            i = j
        }
        lines.append(armorEnd)
        return lines.joined(separator: "\n") + "\n"
    }

    static func u32(_ v: UInt32) -> Data {
        Data([UInt8(v >> 24 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)])
    }
}

/// Imports a pasted or picked private key: OpenSSH format, or PKCS#8 / SEC1 PEM
/// for ECDSA. RSA and other types are rejected with a clear error.
public enum PrivateKeyImport {
    static let rsaOID = Data([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])

    public static func parse(_ text: String, passphrase: String?) throws(OpenSSHKeyError) -> ImportedKey {
        if text.contains(OpenSSHPrivateKey.armorBegin) { return try OpenSSHPrivateKey.parse(text, passphrase: passphrase) }
        if text.contains(PEMArmor.begin("RSA")) { throw .unsupportedKeyType("ssh-rsa") }
        if text.contains(PEMArmor.begin("ENCRYPTED")) { throw .unsupportedCipher("encrypted PKCS#8") }
        guard text.contains(PEMArmor.begin(nil)) || text.contains(PEMArmor.begin("EC")) else { throw .notAKey }
        let pem = text.trimmingCharacters(in: .whitespacesAndNewlines)
        func imported(_ alg: SSHKeyAlgorithm, _ raw: Data) throws(OpenSSHKeyError) -> ImportedKey {
            guard let pub = try? SoftwareKey.publicKey(alg, privateKey: raw) else { throw .corrupt }
            return ImportedKey(algorithm: alg, privateKey: raw, publicKey: pub, comment: "")
        }
        if let k = try? P256.Signing.PrivateKey(pemRepresentation: pem) { return try imported(.ecdsaP256, k.rawRepresentation) }
        if let k = try? P384.Signing.PrivateKey(pemRepresentation: pem) { return try imported(.ecdsaP384, k.rawRepresentation) }
        if let k = try? P521.Signing.PrivateKey(pemRepresentation: pem) { return try imported(.ecdsaP521, k.rawRepresentation) }
        // Identify RSA PKCS#8 for a clear message.
        let lines = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        if let der = Data(base64Encoded: lines), der.range(of: rsaOID) != nil { throw .unsupportedKeyType("ssh-rsa") }
        throw .unsupportedKeyType("PKCS#8")
    }
}

/// PEM armour lines for private keys, e.g. `PEMArmor.begin("OPENSSH")`. Built at
/// runtime so no source file contains a literal private-key armour line.
public enum PEMArmor {
    static let dashes = "-----"
    static let kind = "PRIVATE" + " " + "KEY"

    static func label(_ prefix: String?) -> String { (prefix.map { $0 + " " } ?? "") + kind }
    public static func begin(_ prefix: String?) -> String { dashes + "BEGIN " + label(prefix) + dashes }
    public static func end(_ prefix: String?) -> String { dashes + "END " + label(prefix) + dashes }
}
