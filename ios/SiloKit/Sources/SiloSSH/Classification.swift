import Foundation

/// What a piece of data handed to the agent for signing actually is
/// (PROTOCOL.md §7). The phone derives this itself; desktop context is advisory.
public enum DataClassification: Equatable, Sendable {
    case sshsig(SSHSIGInfo)
    case userAuth(UserAuthInfo)
    /// A server's PAM module, usually for sudo.
    case pam(PAMRequestInfo)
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

/// What `pam_ssh_agent_auth` (or `pam_rssh` with `challenge=pam_ssh_agent_auth`)
/// asks to have signed. All of it is the server's own account of itself.
public struct PAMRequestInfo: Equatable, Sendable {
    /// `PAM_USER`. For sudo this is the account whose authentication is asked for
    /// (normally the caller), *not* the one the command will run as.
    public var user: String
    public var requestingUser: String
    public var service: String
    public var directory: String
    /// The command line; empty if the module couldn't read it.
    public var command: [String]
    /// The module may have dropped the end of the command: `pam_ssh_agent_auth`
    /// keeps 256 bytes of an argument and 255 arguments, and doesn't say so.
    public var commandMayBeCut: Bool
    public var host: String
    public var time: UInt64
    /// Public key blob the server asks about.
    public var key: Data
}

public enum DataClassifier {
    static let msgUserAuthRequest: UInt8 = 50
    static let methodPublicKey = "publickey"
    static let methodHostBound = "publickey-hostbound-v00@openssh.com"
    static let msgUserAuthTrustRequest: UInt8 = 54
    static let pamService = "pam_ssh_agent_auth"
    static let pamRequestV1: UInt32 = 101
    static let pamMinCookie = 16
    static let pamArgumentLimit = 256
    static let pamArgumentCountLimit = 255

    /// Never fails: anything that does not parse strictly is `.unknown`.
    public static func classify(_ data: Data) -> DataClassification {
        if let s = sshsig(data) { return .sshsig(s) }
        if let u = userAuth(data) { return .userAuth(u) }
        if let p = pam(data) { return .pam(p) }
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

    /// string request ‖ byte 54 ‖ string requesting user ‖ string "pam_ssh_agent_auth" ‖
    /// string "publickey" ‖ bool TRUE ‖ string algorithm ‖ string public key blob, where
    /// request = uint32 101 ‖ string cookie ‖ string user ‖ string requesting user ‖
    /// string service ‖ string directory ‖ string command ‖ string host ‖ uint64 time.
    static func pam(_ data: Data) -> PAMRequestInfo? {
        var r = SSHReader(data)
        do {
            let request = try r.readString()
            guard try r.readByte() == msgUserAuthTrustRequest else { return nil }
            let outerUser = try r.readString()
            guard try r.readString() == Data(pamService.utf8), try r.readString() == Data(methodPublicKey.utf8),
                  try r.readByte() == 1 else { return nil }
            _ = try r.readString() // algorithm
            let key = try r.readString()
            try r.ensureAtEnd()

            r = SSHReader(request)
            guard try r.readUInt32() == pamRequestV1, try r.readString().count >= pamMinCookie else { return nil }
            let user = try r.readString(), requestingUser = try r.readString()
            let service = try r.readString()
            let directory = try r.readString()
            let command = try pamCommand(try r.readString())
            let host = try r.readString()
            let time = UInt64(try r.readUInt32()) << 32 | UInt64(try r.readUInt32())
            try r.ensureAtEnd()
            guard requestingUser == outerUser, let u = String(validating: user, as: UTF8.self),
                  let ru = String(validating: requestingUser, as: UTF8.self),
                  let s = String(validating: service, as: UTF8.self), let h = String(validating: host, as: UTF8.self)
            else { return nil }
            return PAMRequestInfo(
                user: u, requestingUser: ru, service: s, directory: String(decoding: directory, as: UTF8.self),
                // An argument may be cut in the middle of a character.
                command: command.map { String(decoding: $0, as: UTF8.self) },
                commandMayBeCut: command.count >= pamArgumentCountLimit || command.contains { $0.count == pamArgumentLimit },
                host: h, time: time, key: key)
        } catch {
            return nil
        }
    }

    /// uint32 count ‖ count × string, or nothing at all.
    private static func pamCommand(_ data: Data) throws(SSHWireError) -> [Data] {
        guard !data.isEmpty else { return [] }
        var r = SSHReader(data)
        let count = try r.readUInt32()
        guard count > 0 else { throw .truncated }
        var args: [Data] = []
        for _ in 0 ..< count { args.append(try r.readString()) } // ends at the first missing one
        try r.ensureAtEnd()
        return args
    }
}
