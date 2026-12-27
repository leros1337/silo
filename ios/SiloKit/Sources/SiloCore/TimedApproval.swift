import Foundation
import SiloKeys
import SiloProtocol
import SiloSSH

// Timed approvals (PROTOCOL.md §4.4.1): after one Face ID the user lets a `timed`
// key sign matching requests for a few minutes. The notification extension does
// the signing, because Silo is normally in the background then.

/// What a timed approval covers. Always something the phone worked out from the
/// data being signed, never a desktop's description of it.
public enum TimedScope: Codable, Hashable, Sendable {
    /// Any Git commit or tag signature. The phone only ever sees a hash of it.
    case gitSigning
    /// SSH logins as `user` to the server with this host key (SHA-256 fingerprint).
    case login(user: String, hostKey: String)

    public var title: String {
        switch self {
        case .gitSigning: String(localized: "Git signing")
        case .login: String(localized: "SSH login")
        }
    }

    public func detail(_ hosts: HostNames = HostNames()) -> String {
        switch self {
        case .gitSigning: String(localized: "Any Git commit or tag")
        case let .login(user, hostKey):
            String(localized: "as \(ActionText.visible(user)) to \(hosts.name(for: hostKey) ?? hostKey)")
        }
    }
}

/// Why a request always needs its own approval.
public enum TimedRefusal: Error, Equatable, Sendable, CaseIterable {
    case unsupportedData, action, serverApproval, forwarded, originUnknown, hostNotVerified

    public var message: String {
        switch self {
        case .unsupportedData: String(localized: "Only Git signatures and SSH logins can be approved for a time.")
        case .action: String(localized: "Actions are always approved one at a time.")
        case .serverApproval: String(localized: "Sudo and other requests from a server are always approved one at a time.")
        case .forwarded: String(localized: "Requests from a forwarded agent are always approved one at a time.")
        case .originUnknown:
            String(localized: "The desktop didn't confirm that this request comes from the computer itself, so it can only be approved once. Updating silo-agent may help.")
        case .hostNotVerified: String(localized: "Silo couldn't verify the server's host key, so this login can only be approved once.")
        }
    }
}

public enum TimedApproval {
    /// Every time Silo can offer, in seconds. The user picks which ones the
    /// approval sheet shows.
    public static let durations: [Int64] = [60, 300, 900, 3600, 14_400]
    /// Shown until the user changes it: 4 hours only on request.
    public static let standardChoices: [Int64] = [60, 300, 900, 3600]

    /// The user's stored choices: known values only, shortest first, never none.
    public static func choices(_ stored: [Int64]?) -> [Int64] {
        let valid = durations.filter { stored?.contains($0) ?? false }
        return valid.isEmpty ? standardChoices : valid
    }

    /// `choices` with one time shown or hidden; the last one stays.
    public static func choices(_ current: [Int64], _ seconds: Int64, shown: Bool) -> [Int64] {
        let next = durations.filter { $0 == seconds ? shown : current.contains($0) }
        return next.isEmpty ? current : next
    }

    /// What the approval sheet preselects (0 = once): the user's default from
    /// Settings, but only for a timed key and a request that can be covered.
    public static func preselected(default seconds: Int64, choices: [Int64] = durations, policy: KeyPolicy?,
                                   request: SignRequest) -> Int64 {
        guard policy == .timed, choices.contains(seconds), durations.contains(seconds), case .success = scope(of: request) else { return 0 }
        return seconds
    }

    /// The scope a request falls under, or why it can't be covered.
    public static func scope(of req: SignRequest) -> Result<TimedScope, TimedRefusal> {
        let ctx = req.ctx
        if ctx?.action != nil || ctx?.actionUnreadable == true { return .failure(.action) }
        let data = DataClassifier.classify(req.data.data)
        if data == .unknown { return .failure(.unsupportedData) }
        if case .pam = data { return .failure(.serverApproval) }
        if ctx?.sessionBind?.forwarded == true { return .failure(.forwarded) }
        guard ctx?.local == true else { return .failure(.originUnknown) }
        switch data {
        case let .sshsig(sig):
            guard sig.namespace == "git" else { return .failure(.unsupportedData) }
            // A connection bound to an SSH session has no business signing commits.
            return ctx?.sessionBind == nil ? .success(.gitSigning) : .failure(.forwarded)
        case let .userAuth(ua):
            guard ua.service == "ssh-connection", ua.key == req.key.data else { return .failure(.unsupportedData) }
            guard let host = verifiedHostKey(ua, ctx?.sessionBind) else { return .failure(.hostNotVerified) }
            return .success(.login(user: ua.user, hostKey: SSHFingerprint.sha256(host)))
        case .pam, .unknown:
            return .failure(.unsupportedData)
        }
    }

    /// The server's host key, if that key signed the session id this login is for.
    /// The signature made here is only good in that session, so it can't be used
    /// at another server. RSA host keys aren't supported.
    static func verifiedHostKey(_ ua: UserAuthInfo, _ bind: SignRequest.SessionBind?) -> Data? {
        guard let blob = bind?.hostKey?.data, let sig = bind?.signature?.data, !ua.sessionID.isEmpty,
              ua.hostKey == nil || ua.hostKey == blob,
              let key = try? SSHPublicKey(blob: blob),
              (try? SSHSignature.verify(blob: sig, data: ua.sessionID, key: key)) == true
        else { return nil }
        return blob
    }
}

/// Wall clock plus a clock the user can't set (it also runs while the phone sleeps).
public struct TimedClock: Sendable {
    public var now: @Sendable () -> Int64
    public var uptime: @Sendable () -> Int64
    public init(now: @escaping @Sendable () -> Int64, uptime: @escaping @Sendable () -> Int64) {
        self.now = now; self.uptime = uptime
    }
    public static let system = TimedClock(now: { Int64(Date().timeIntervalSince1970) },
                                          uptime: { Int64(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000_000_000) })
}

/// One timed approval: this desktop, this key, this scope, until then.
public struct TimedGrant: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var desktopID: String
    public var desktopName: String
    public var keyID: String
    public var keyName: String
    public var scope: TimedScope
    public var createdAt: Int64
    public var expiresAt: Int64
    public var createdUptime: Int64

    /// Both clocks must agree, so setting the date back doesn't extend it, and
    /// restarting the phone ends it.
    public func isActive(_ clock: TimedClock) -> Bool {
        let now = clock.now(), ran = clock.uptime() - createdUptime
        return now < expiresAt && now >= createdAt - 60 && ran >= 0 && ran < expiresAt - createdAt
    }
}

/// A request signed under a timed approval, for the history in the app.
public struct AutoSignature: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var at: Int64
    public var title: String
    public var detail: String
    public var desktopName: String
    public var keyName: String
    /// Absent in entries from older builds.
    public var kind: RequestKind?
}

/// One small file per value, so the app and the extension never rewrite each
/// other's changes: a revoked approval can't come back.
struct JSONDirectory<Value: Codable & Sendable>: Sendable {
    let directory: URL

    func save(_ v: Value, name: String) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try JSONEncoder().encode(v).write(to: directory.appendingPathComponent(name + ".json"),
                                          options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    func all() -> [(url: URL, value: Value?)] {
        ((try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == "json" }
            .map { url in (url, (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode(Value.self, from: $0) }) }
    }
}

extension AppGroupContainer {
    static let autoSignatureLimit = 50

    var grantFiles: JSONDirectory<TimedGrant> { .init(directory: root.appendingPathComponent("timed", isDirectory: true)) }
    var autoSignatureFiles: JSONDirectory<AutoSignature> { .init(directory: root.appendingPathComponent("auto-signed", isDirectory: true)) }

    /// Active timed approvals, oldest first. Expired ones are deleted.
    public func timedGrants(clock: TimedClock = .system) -> [TimedGrant] {
        let names = Dictionary(desktops.load().map { ($0.id, $0.displayName) }, uniquingKeysWith: { a, _ in a })
        return grantFiles.all().compactMap { f -> TimedGrant? in
            if var g = f.value, g.isActive(clock) {
                g.desktopName = names[g.desktopID] ?? g.desktopName // renamed since?
                return g
            }
            // Unreadable may just mean "not yet": only delete what is known to be over.
            if f.value != nil { try? FileManager.default.removeItem(at: f.url) }
            return nil
        }
        .sorted { ($0.createdAt, $0.id) < ($1.createdAt, $1.id) }
    }

    /// Starts a timed approval (the caller has just authenticated the user),
    /// replacing one for the same desktop, key and scope.
    @discardableResult
    public func startTimedApproval(for p: PendingRequest, key: SSHKey, seconds: Int64, clock: TimedClock = .system) throws -> TimedGrant {
        let scope = try TimedApproval.scope(of: p.request).get()
        guard key.policy == .timed, key.blob == p.request.key.data, TimedApproval.durations.contains(seconds) else {
            throw TimedRefusal.unsupportedData
        }
        let now = clock.now()
        let g = TimedGrant(id: UUID().uuidString, desktopID: p.desktopID, desktopName: p.desktopName, keyID: key.id,
                           keyName: key.name, scope: scope, createdAt: now, expiresAt: now + seconds, createdUptime: clock.uptime())
        revokeTimedGrants { $0.desktopID == g.desktopID && $0.keyID == g.keyID && $0.scope == g.scope }
        try grantFiles.save(g, name: g.id)
        return g
    }

    public func revokeTimedGrants(where match: (TimedGrant) -> Bool) {
        for f in grantFiles.all() where f.value.map(match) ?? false { try? FileManager.default.removeItem(at: f.url) }
    }

    /// Everything, including files that can't be read.
    public func revokeAllTimedGrants() { try? FileManager.default.removeItem(at: grantFiles.directory) }

    /// Newest first.
    public func autoSignatures() -> [AutoSignature] {
        autoSignatureFiles.all().compactMap(\.value).sorted { ($0.at, $0.id) > ($1.at, $1.id) }
    }

    func record(_ s: AutoSignature, name: String) throws {
        try autoSignatureFiles.save(s, name: name)
        let old = autoSignatureFiles.all().sorted { ($0.value?.at ?? 0) > ($1.value?.at ?? 0) }.dropFirst(Self.autoSignatureLimit)
        for f in old { try? FileManager.default.removeItem(at: f.url) }
    }

    func forgetAutoSignature(name: String) {
        try? FileManager.default.removeItem(at: autoSignatureFiles.directory.appendingPathComponent(name + ".json"))
    }

    public func clearAutoSignatures() { try? FileManager.default.removeItem(at: autoSignatureFiles.directory) }
}

/// Signs a request that an active timed approval covers (notification extension).
public struct TimedSigner: Sendable {
    public typealias Deliver = @Sendable (Envelope, DeliveryTarget) async throws -> DeliveryOutcome

    let responder: RequestResponder
    let container: AppGroupContainer
    let clock: TimedClock

    public init(identity: any TransportIdentity, keyStore: any SSHKeyStore, container: AppGroupContainer, clock: TimedClock = .system) {
        responder = RequestResponder(identity: identity, keyStore: keyStore, container: container)
        self.container = container
        self.clock = clock
    }

    /// The approval covering `p`, or nil: then the user is asked as usual.
    public func grant(for p: PendingRequest) -> TimedGrant? {
        guard case let .success(scope) = TimedApproval.scope(of: p.request), !p.isExpired(now: clock.now()),
              container.trustedPendingRequest(id: p.id) != nil,
              // Throws while the phone is locked: timed keys are readable only when unlocked.
              let key = try? responder.key(for: p), key.policy == .timed, !key.invalidated
        else { return nil }
        return container.timedGrants(clock: clock).first {
            $0.desktopID == p.desktopID && $0.keyID == key.id && $0.scope == scope
        }
    }

    /// Signs and delivers `p`. Returns nil, leaving the request pending for the
    /// user, if nothing covers it or anything goes wrong.
    public func sign(_ p: PendingRequest, deliver: Deliver) async -> TimedGrant? {
        guard let g = grant(for: p), let target = try? responder.target(for: p),
              let result = try? responder.approval(for: p, context: nil, now: clock.now()), !result.keyInvalidated,
              grant(for: p)?.id == g.id // revoked meanwhile?
        else { return nil }
        // Recorded first: no automatic signature leaves the phone without a trace.
        let name = UUID().uuidString
        let entry = AutoSignature(id: name, at: clock.now(), title: g.scope.title, detail: g.scope.detail(container.hostNames()),
                                  desktopName: g.desktopName, keyName: g.keyName, kind: g.scope.kind)
        guard (try? container.record(entry, name: name)) != nil else { return nil }
        do {
            let outcome = try await deliver(result.envelope, target)
            container.recordDelivery(desktopID: p.desktopID, viaRelay: outcome.viaRelay, at: Date(timeIntervalSince1970: TimeInterval(clock.now())))
        } catch {
            // Keep the entry when the answer may have arrived (timeout, lost reply).
            if case DeliveryError.rejected = error { container.forgetAutoSignature(name: name) }
            return nil
        }
        container.pending.delete(id: p.id)
        return g
    }
}

extension NotificationText {
    /// e.g. "Signed automatically · mac-studio".
    public static func autoTitle(_ g: TimedGrant) -> String {
        [String(localized: "Signed automatically"), g.desktopName].joined(separator: " · ")
    }

    public static func autoBody(_ g: TimedGrant, hosts: HostNames = HostNames()) -> String {
        let until = Date(timeIntervalSince1970: TimeInterval(g.expiresAt)).formatted(date: .omitted, time: .shortened)
        return "\(g.scope.title): \(g.scope.detail(hosts))\n" + String(localized: "Key \(g.keyName), approved until \(until)")
    }
}
