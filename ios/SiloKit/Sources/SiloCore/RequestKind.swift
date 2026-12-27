import SiloSSH

/// What a request is, for its colour. Worked out by the phone from the
/// data being signed, never from a desktop's description of it. A push, pull and
/// clone look the same here: they are all a login to a Git server.
public enum RequestKind: String, Codable, Hashable, Sendable, CaseIterable {
    case gitServer, gitSigning, login, command, serverApproval, fileSignature, unknown

    /// Git servers log everyone in as `git`; GitHub, GitLab and Bitbucket are also
    /// known by their host keys. Names the user gave to servers don't count.
    static func login(user: String, hostKey: String?) -> RequestKind {
        user == "git" || hostKey.flatMap(KnownHosts.name(forFingerprint:)) != nil ? .gitServer : .login
    }
}

extension TimedScope {
    public var kind: RequestKind {
        switch self {
        case .gitSigning: .gitSigning
        case let .login(user, hostKey): .login(user: user, hostKey: hostKey)
        }
    }
}
