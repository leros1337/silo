import SiloSSH

/// What a request is, for its colour. Worked out by the phone from the
/// data being signed, never from a desktop's description of it. A push, pull and
/// clone look the same here: they are all a login to a Git server.
public enum RequestKind: String, Codable, Hashable, Sendable, CaseIterable {
    case gitServer, gitSigning, login, command, fileSignature, unknown

    /// Git servers log everyone in as `git`; GitHub, GitLab and Bitbucket are also
    /// known by their host keys (`hostName`).
    static func login(user: String, hostName: String?) -> RequestKind {
        user == "git" || hostName != nil ? .gitServer : .login
    }
}

extension TimedScope {
    public var kind: RequestKind {
        switch self {
        case .gitSigning: .gitSigning
        case let .login(user, hostKey): .login(user: user, hostName: KnownHosts.name(forFingerprint: hostKey))
        }
    }
}
