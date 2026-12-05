import Foundation

/// What a piece of data handed to the agent for signing actually is
/// (PROTOCOL.md §7). The phone derives this itself; desktop context is advisory.
public enum DataClassification: Equatable, Sendable {
    case sshsig(SSHSIGInfo)
    case userAuth(UserAuthInfo)
    case unknown
}

public struct SSHSIGInfo: Equatable, Sendable {
    public var namespace: String
    public var hashAlgorithm: String
    public init(namespace: String, hashAlgorithm: String) {
        self.namespace = namespace
        self.hashAlgorithm = hashAlgorithm
    }
}

public struct UserAuthInfo: Equatable, Sendable {
    public var sessionID: Data
    public var user: String
    public var service: String
    public var algorithm: String
    /// Public key blob the client is authenticating with.
    public var key: Data
    /// `publickey-hostbound-v00@openssh.com`: server host key blob signed into the request.
    public var hostBound: Bool
    public var hostKey: Data?
}

public enum DataClassifier {
    static let msgUserAuthRequest: UInt8 = 50
    static let methodPublicKey = "publickey"
    static let methodHostBound = "publickey-hostbound-v00@openssh.com"

    /// Never fails: anything that does not parse strictly is `.unknown`.
    public static func classify(_ data: Data) -> DataClassification {
        if let s = sshsig(data) { return .sshsig(s) }
        if let u = userAuth(data) { return .userAuth(u) }
        return .unknown
    }

    /// "SSHSIG" ‖ string namespace ‖ string reserved ‖ string hash_algorithm ‖ string H(message)
    static func sshsig(_ data: Data) -> SSHSIGInfo? {
        let magic = Data("SSHSIG".utf8)
        guard data.count >= magic.count, data.prefix(magic.count) == magic else { return nil }
        var r = SSHReader(Data(data.dropFirst(magic.count)))
        do {
            let ns = try r.readString()
            _ = try r.readString()
            let alg = try r.readStringUTF8()
            _ = try r.readString()
            try r.ensureAtEnd()
            guard !ns.isEmpty else { return nil }
            return SSHSIGInfo(namespace: String(decoding: ns, as: UTF8.self), hashAlgorithm: alg)
        } catch {
            return nil
        }
    }

    /// SSH_MSG_USERAUTH_REQUEST signature payload (RFC 4252 §7, OpenSSH PROTOCOL §2.5 hostbound).
    static func userAuth(_ data: Data) -> UserAuthInfo? {
        var r = SSHReader(data)
        do {
            let session = try r.readString()
            guard try r.readByte() == msgUserAuthRequest else { return nil }
            let user = try r.readStringUTF8()
            let service = try r.readStringUTF8()
            let method = try r.readStringUTF8()
            guard try r.readByte() == 1 else { return nil }
            let alg = try r.readStringUTF8()
            let key = try r.readString()
            var info = UserAuthInfo(sessionID: session, user: user, service: service, algorithm: alg,
                                    key: key, hostBound: false, hostKey: nil)
            switch method {
            case methodPublicKey: break
            case methodHostBound:
                info.hostBound = true
                info.hostKey = try r.readString()
            default: return nil
            }
            try r.ensureAtEnd()
            return info
        } catch {
            return nil
        }
    }
}
