import Foundation
import SiloKeys
import SiloProtocol
import SiloSSH

/// What the approval UI and notification show. `title`/`detail`/`warning` come
/// from the phone's own parse of `data` (§7); `reported*` fields are the
/// desktop's advisory context and must be labelled as such.
public struct RequestSummary: Hashable, Sendable {
    /// Colour in the app; from the phone's own parse, like `title`.
    public var kind: RequestKind = .unknown
    public var title: String
    public var detail: String
    public var warning: String?
    /// The SSH key on this phone matching `request.key`; nil = not on this phone.
    public var keyName: String?
    public var keyPolicy: KeyPolicy?
    /// The matching key was invalidated by a Face ID / Touch ID change (§4.4).
    public var keyInvalidated: Bool = false
    /// Secure Enclave or software key (badge in the approval sheet).
    public var keyStorage: KeyStorageKind?
    /// Algorithm of the requested key (from its blob).
    public var keyAlgorithm: SSHKeyAlgorithm?
    public var hostName: String?
    public var hostFingerprint: String?
    /// The server is in the built-in table; else `hostName` is the user's own.
    public var hostIsBuiltIn: Bool = false
    /// Sudo or another PAM service on a server, from the signed data.
    public var server: ServerApproval?
    /// The user's name for the desktop, else the one stored at pairing (§4.1):
    /// the primary label, never `ctx.desktop`.
    public var desktopName: String
    /// The name stored at pairing, when the user has renamed the desktop.
    public var desktopOriginalName: String?
    /// Fingerprint of the sending desktop's signing key (§5).
    public var desktopFingerprint: String?
    /// `ctx.desktop` when it differs from the stored name (warning line only).
    public var reportedNameMismatch: String?
    /// Paired within the last 7 days.
    public var desktopIsNew: Bool = false
    public var reportedProcess: String?
    public var reportedProcessPath: String?
    public var forwarded: Bool
    public var expires: Int64
    /// §4.1.1: the command this login runs, set only when it agrees with the
    /// login being signed (user and host key).
    public var action: ActionSummary?
}

/// What a server's PAM module says it asks for (§7), ready to show. The server
/// wrote all of it, so nothing here proves which server it is.
public struct ServerApproval: Hashable, Sendable {
    /// PAM service: `sudo`, `su`, …
    public var service: String
    public var host: String
    public var requestedBy: String
    /// Whose authentication is asked for, when it isn't the one asking.
    public var account: String?
    /// Shell-quoted, with hidden characters escaped; nil = not reported.
    public var command: String?
    public var directory: String?
    /// The server the agent was forwarded to, reported by the desktop: the
    /// user's or built-in name, else the fingerprint.
    public var via: String?
}

/// A verified §4.1.1 action, ready to show.
public struct ActionSummary: Hashable, Sendable {
    public var name: String
    /// `ssh` or `git`.
    public var via: String
    /// Shell-quoted, with hidden characters escaped (`ActionText.command`).
    public var command: String
    public var host: String
    public var user: String
    public var dir: String?
    /// The local process chain that started it, e.g. "silo-agent ← claude ← zsh".
    public var caller: String?

    public init(name: String, via: String, command: String, host: String, user: String, dir: String? = nil, caller: String? = nil) {
        self.name = name; self.via = via; self.command = command; self.host = host; self.user = user
        self.dir = dir; self.caller = caller
    }
}

extension RequestSummary {
    /// Secondary warning when `ctx.desktop` differs from the stored name (§4.1).
    public static func reportsItselfAs(_ name: String) -> String {
        String(localized: "Reports itself as “\(name)”")
    }

    public static var invalidatedKeyMessage: String {
        String(localized: "key.invalidated.message",
               defaultValue: "This key was invalidated by a \(BiometryKind.current.name) change. Create a new key and replace it on your servers.")
    }

    /// Software keys can't be *decrypted* anymore (their strict wrapping key is gone).
    public static func invalidatedMessage(storage: KeyStorageKind) -> String {
        switch storage {
        case .secureEnclave: invalidatedKeyMessage
        case .software:
            String(localized: "key.invalidated.software.message",
                   defaultValue: "This key was invalidated by a \(BiometryKind.current.name) change and can't be decrypted anymore. Import a backup or create a new key and replace it on your servers.")
        }
    }
}

public enum RequestDescriber {
    /// `desktop`: the stored record of the authenticated sender (`env.from`); its
    /// name and fingerprint are the label (§4.1).
    public static func describe(_ p: PendingRequest, keys: [KeyIndexEntry], desktop: DesktopRecord? = nil, now: Date = Date(),
                                hosts: HostNames = HostNames()) -> RequestSummary {
        let req = p.request
        let key = keys.first { $0.blob == req.key.data }
        let ctx = req.ctx
        var chain = ctx?.process?.chain ?? []
        if chain.isEmpty, let n = ctx?.process?.name { chain = [n] }

        var s = RequestSummary(
            title: "", detail: "", warning: nil, keyName: key?.name, keyPolicy: key?.policy,
            keyAlgorithm: SSHKeyAlgorithm(blob: req.key.data),
            hostName: nil, hostFingerprint: nil, desktopName: desktop?.displayName ?? p.desktopName,
            desktopFingerprint: desktop?.fingerprint, reportedNameMismatch: nil, desktopIsNew: desktop?.isNew(now: now) ?? false,
            reportedProcess: chain.isEmpty ? nil : chain.joined(separator: " ← "),
            reportedProcessPath: ctx?.process?.path, forwarded: ctx?.sessionBind?.forwarded ?? false,
            expires: req.expires)

        if let d = desktop, d.customName != nil { s.desktopOriginalName = d.name }
        s.keyInvalidated = key?.isInvalidated ?? false
        if let reported = ctx?.desktop?.trimmingCharacters(in: .whitespacesAndNewlines), !reported.isEmpty, reported != (desktop?.name ?? p.desktopName) {
            s.reportedNameMismatch = reported
        }
        s.keyStorage = key?.keyStorage

        switch DataClassifier.classify(req.data.data) {
        case let .sshsig(sig):
            s.kind = sig.namespace == "git" ? .gitSigning : .fileSignature
            if sig.namespace == "git" {
                s.title = String(localized: "Git signing")
                s.detail = String(localized: "Git commit/tag signature (\(sig.hashAlgorithm))")
            } else {
                s.title = String(localized: "SSH signature")
                s.detail = String(localized: "ssh-keygen -Y sign, namespace \"\(sig.namespace)\"")
            }
        case let .userAuth(ua):
            s.title = String(localized: "SSH login")
            // silo-agent always serialises host_key; empty means "no session-bind".
            let bound = ctx?.sessionBind?.hostKey?.data.nilIfEmpty
            let hostKey = ua.hostKey ?? bound
            let fromDesktop = ua.hostKey == nil && bound != nil
            if let hostKey {
                let fp = SSHFingerprint.sha256(hostKey)
                s.hostFingerprint = fp
                s.hostName = hosts.name(for: fp)
                s.hostIsBuiltIn = KnownHosts.name(forFingerprint: fp) != nil
                let host = s.hostName ?? String(localized: "unknown host \(fp)")
                s.detail = String(localized: "as \(ua.user) to \(host)")
                if fromDesktop { s.detail += " " + String(localized: "(reported by desktop)") }
            } else {
                s.detail = String(localized: "as \(ua.user) (host not identified)")
            }
            s.kind = .login(user: ua.user, hostKey: s.hostFingerprint)
            var warnings: [String] = []
            if let a = ctx?.action {
                if ActionText.wellFormed(a), a.user == ua.user, let fp = s.hostFingerprint, fp == a.hostKey {
                    s.action = summary(a)
                } else {
                    warnings.append(mismatch(a.name))
                }
            }
            if let hk = ua.hostKey, let bound, hk != bound {
                warnings.append(String(localized: "The host key in the request differs from the one the desktop reported."))
            }
            if ua.key != req.key.data {
                warnings.append(String(localized: "The login is for a different key than the one requested."))
            }
            s.warning = warnings.isEmpty ? nil : warnings.joined(separator: " ")
        case let .pam(pam):
            let via = ctx?.sessionBind?.hostKey?.data.nilIfEmpty.map(SSHFingerprint.sha256)
            let a = approval(pam, via: via.map { hosts.name(for: $0) ?? $0 })
            s.server = a
            s.kind = .serverApproval
            s.title = a.service
            // The server first: a long command must not push it out of sight.
            let command = a.command ?? String(localized: "command not reported")
            s.detail = String(localized: "on \(a.host) by \(a.requestedBy): \(command)")
            var warnings: [String] = []
            if a.command == nil {
                warnings.append(String(localized: "The server didn't say which command this is for."))
            } else if pam.commandMayBeCut {
                warnings.append(String(localized: "The command may be longer than shown: the server may have cut it."))
            }
            if pam.key != req.key.data {
                warnings.append(String(localized: "The server asks about a different key than the one requested."))
            }
            s.warning = warnings.isEmpty ? nil : warnings.joined(separator: " ")
        case .unknown:
            s.title = String(localized: "Unknown data")
            s.detail = String(localized: "\(req.data.data.count) bytes that are not a Git signature, an SSH login or a sudo request")
            s.warning = String(localized: "Only approve if you know exactly what this is.")
        }
        // §4.1.1: an action is only ever shown on the SSH login it matches.
        if s.action == nil {
            var extra: String?
            if let a = ctx?.action, s.warning?.contains(mismatch(a.name)) != true { extra = mismatch(a.name) }
            if ctx?.actionUnreadable == true {
                extra = String(localized: "The desktop sent a command description that can't be read. Treat this as a plain request.")
            }
            if let extra { s.warning = [s.warning, extra].compactMap { $0 }.joined(separator: " ") }
        }
        if let a = s.action {
            s.kind = .command
            s.title = String(localized: "Run \(a.name)")
            if a.via == "git", let dir = a.dir {
                s.detail = String(localized: "\(a.command) in \(ActionText.visible(dir)), via \(a.user)@\(a.host)")
            } else {
                s.detail = String(localized: "\(a.command) on \(a.host) as \(a.user)")
            }
        }
        return s
    }

    static func approval(_ p: PAMRequestInfo, via: String?) -> ServerApproval {
        func shown(_ s: String, or missing: String) -> String { s.isEmpty ? missing : ActionText.visible(s) }
        let unknown = String(localized: "unknown")
        return ServerApproval(service: shown(p.service, or: "PAM"), host: shown(p.host, or: String(localized: "an unnamed server")),
                              requestedBy: shown(p.requestingUser, or: unknown),
                              account: p.user == p.requestingUser ? nil : shown(p.user, or: unknown),
                              command: p.command.isEmpty ? nil : ActionText.command(p.command),
                              directory: p.directory.isEmpty ? nil : ActionText.visible(p.directory), via: via)
    }

    static func mismatch(_ name: String) -> String {
        String(localized: "The desktop says this runs action “\(ActionText.visible(name))”, but that doesn't match the login being signed. Treat it as a plain login.")
    }

    static func summary(_ a: SignRequest.Action) -> ActionSummary {
        var chain = a.caller?.chain ?? []
        if chain.isEmpty, let n = a.caller?.name { chain = [n] }
        return ActionSummary(name: a.name, via: a.via, command: ActionText.command(a.argv), host: ActionText.visible(a.host),
                             user: ActionText.visible(a.user), dir: a.dir.map(ActionText.visible),
                             caller: chain.isEmpty ? nil : chain.map(ActionText.visible).joined(separator: " ← "))
    }
}

public enum NotificationText {
    /// e.g. "Git signing · mac-studio · key GitHub".
    public static func title(_ s: RequestSummary) -> String {
        let key = s.keyName.map { String(localized: "key \($0)") } ?? String(localized: "unknown key")
        return [s.title, s.desktopName, key].joined(separator: " · ")
    }

    public static func body(_ s: RequestSummary) -> String {
        var lines: [String] = []
        var label = s.desktopName
        if let fp = s.desktopFingerprint { label += " · " + fp }
        if s.desktopIsNew { label += " · " + String(localized: "New") }
        lines.append(label)
        if let r = s.reportedNameMismatch { lines.append(RequestSummary.reportsItselfAs(r)) }
        if let w = s.warning { lines.append(String(localized: "Warning: \(w)")) }
        lines.append(s.detail)
        if let c = s.action?.caller { lines.append(String(localized: "Started by \(c)")) }
        return lines.joined(separator: "\n")
    }

    public static let genericTitle = String(localized: "Silo")
    public static let genericBody = String(localized: "Signature request — open Silo to review")
}

extension Data {
    var nilIfEmpty: Data? { isEmpty ? nil : self }
}
