import Foundation
import SiloProtocol
import Synchronization

/// Why a desktop has no push grant (shown as a non-blocking warning).
public enum RelayWarning: Error, Equatable, Sendable {
    /// The desktop was paired without a relay.
    case noRelay
    /// The relay could not be reached (or answered with a server error).
    case unreachable
    /// The relay cannot push to this app (bundle id not in `apns_topics`, or `push: none`).
    case cannotNotify
    /// `POST /v1/phones` was rejected.
    case registrationFailed(RelayError)
    /// §6.5 reclaim: no `silo_claim` push arrived in time (e.g. a build without push). Quiet; retried later.
    case claimTimedOut
    /// §6.5 reclaim: the relay rejected the nonce (403).
    case claimRejected

    public var message: String {
        switch self {
        case .noRelay:
            String(localized: "This desktop has no relay; requests arrive only while Silo is open.")
        case .unreachable:
            String(localized: "The relay couldn't be reached. Silo will set up notifications when it's back.")
        case .cannotNotify, .registrationFailed(.topicNotSupported):
            String(localized: "This relay can't send notifications to this app; requests arrive only while Silo is open")
        case .registrationFailed(.tokenInUse):
            String(localized: "The relay says this notification token belongs to another Silo identity. Silo will retry.")
        case .registrationFailed(.rateLimited):
            String(localized: "The relay is rate limiting registrations. Silo will retry later.")
        case .registrationFailed:
            String(localized: "Registering with the relay failed. Silo will retry later.")
        case .claimTimedOut:
            String(localized: "Notifications are still registered to a previous Silo install. Silo will try to reclaim them later.")
        case .claimRejected:
            String(localized: "Reclaiming notifications from a previous Silo install failed. Silo will retry later.")
        }
    }
}

/// Progress of a §6.5 token reclaim, for non-blocking UI.
public enum ClaimProgress: Equatable, Sendable {
    case started(relay: String)
    case succeeded(relay: String)
    /// No nonce push arrived in time; nothing shown (quiet), retried on a later activation.
    case gaveUp(relay: String)
    case failed(relay: String, RelayWarning)
}

/// Receives `silo_claim.nonce` from background pushes (app delegate) and hands
/// it to a waiting reclaim. Nonces delivered before a claim starts are dropped.
public final class ClaimNonceInbox: Sendable {
    private let nonces = Mutex<[String]>([])

    public init() {}

    /// `{"aps":{"content-available":1},"silo_claim":{"nonce":"<b64u 16 bytes>"}}`.
    public static func nonce(from userInfo: [AnyHashable: Any]) -> String? {
        guard let claim = userInfo["silo_claim"] as? [String: Any], let n = claim["nonce"] as? String,
              let raw = try? Base64URL.decode(n), raw.count == 16
        else { return nil }
        return n
    }

    public func deliver(_ nonce: String) { nonces.withLock { $0.append(nonce) } }
    public func reset() { nonces.withLock { $0.removeAll() } }

    /// Waits for the next nonce, polling; nil after `timeout`.
    public func wait(timeout: Duration) async -> String? {
        let deadline = ContinuousClock.now + timeout
        while ContinuousClock.now < deadline {
            if let n = nonces.withLock({ $0.isEmpty ? nil : $0.removeFirst() }) { return n }
            try? await Task.sleep(for: .milliseconds(50))
            if Task.isCancelled { return nil }
        }
        return nonces.withLock { $0.isEmpty ? nil : $0.removeFirst() }
    }
}

/// Result of preparing a relay for a new pairing (§5 step 2).
public struct RelayPairingResult: Sendable {
    public var grant: Grant?
    public var info: RelayInfo?
    public var warning: RelayWarning?
}

/// Result of a registration sync: desktops that received a new grant (send them
/// a `phone_update`) and per-desktop warnings (only for desktops left without a
/// grant: none of their relays could notify this app).
public struct RelaySyncResult: Sendable {
    public var updated: [DesktopRecord] = []
    public var warnings: [String: RelayWarning] = [:]
}

/// What the phone knows about one relay (persisted in the app-group container).
public struct RelayRecord: Codable, Hashable, Sendable {
    public var info: RelayInfo?
    public var infoAt: Int64?
    /// Token last registered successfully (hex; never sent to desktops).
    public var registeredToken: String?
    public var registeredAt: Int64?
    /// Recent `POST /v1/phones/claim` times (the relay allows 3 per hour).
    public var claimAttempts: [Int64]?
}

/// A relay as listed in Settings (§6.5 "Unregistering": users can forget one by hand).
public struct KnownRelay: Hashable, Sendable, Identifiable {
    /// Normalised URL (no trailing slash).
    public var url: String
    public var host: String
    /// This phone's APNs token is registered there.
    public var registered: Bool
    /// Desktops (confirmed or not) using this relay, as primary or backup, sorted by name.
    public var usedBy: [DesktopRecord]

    public var id: String { url }
}

/// A revocation that could not be delivered yet (§6.5: sent on unpair).
public struct PendingRevocation: Codable, Hashable, Sendable {
    public var relay: String
    public var desktop: String
    public var before: Int64
}

/// Phone ↔ relay lifecycle (§5, §6.4, §6.5, §6.8): registration of the APNs token
/// at every relay in use (each desktop's primary and backups), token reclaim on
/// 409, push grants for desktops, revocation on unpair (queued while offline), and
/// unregistering on reset. Relays are always the desktop's (from pairing or a
/// `relay_update`); the phone never overrides them.
///
/// State lives in files, so instances are cheap; callers serialise use (the app
/// drives it from the main actor).
public struct RelayManager: Sendable {
    /// §6.5: re-register at least every 30 days.
    public static let refreshInterval: Int64 = 30 * 86_400
    /// §6.5: at most 3 claims per phone id per hour.
    public static let maxClaimsPerHour = 3

    let container: AppGroupContainer
    let identity: any TransportIdentity
    let topic: String
    let env: String
    let makeClient: @Sendable (URL) -> any RelayAPI
    let now: @Sendable () -> Int64
    let claimInbox: ClaimNonceInbox?
    let claimTimeout: Duration
    let progress: (@Sendable (ClaimProgress) -> Void)?

    /// - Parameters:
    ///   - claimInbox: where background `silo_claim` pushes land; nil disables reclaiming.
    ///   - claimTimeout: how long to wait for the nonce push (§6.5 allows 120 s; we wait 60 s).
    public init(container: AppGroupContainer, identity: any TransportIdentity, topic: String, env: String,
                makeClient: @escaping @Sendable (URL) -> any RelayAPI,
                now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) },
                claimInbox: ClaimNonceInbox? = nil, claimTimeout: Duration = .seconds(60),
                progress: (@Sendable (ClaimProgress) -> Void)? = nil) {
        self.container = container
        self.identity = identity
        self.topic = topic
        self.env = env
        self.makeClient = makeClient
        self.now = now
        self.claimInbox = claimInbox
        self.claimTimeout = claimTimeout
        self.progress = progress
    }

    // MARK: persisted state

    var recordStore: JSONFileStore<[String: RelayRecord]> { .init(url: container.root.appendingPathComponent("relays.json")) }
    var revocationStore: JSONFileStore<[PendingRevocation]> { .init(url: container.root.appendingPathComponent("revocations.json")) }

    public func record(for relay: String) -> RelayRecord? { loadRecords()[Self.key(relay)] }
    public var registeredRelays: [String] { loadRecords().filter { $0.value.registeredToken != nil }.map(\.key).sorted() }
    public var pendingRevocations: [PendingRevocation] { revocationStore.load() ?? [] }

    /// The records by `key`. Files from older builds were keyed with trailing
    /// slashes trimmed only; they are re-keyed here (and saved) so their
    /// registrations are still found. Two old keys for one relay keep the newer
    /// registration.
    private func loadRecords() -> [String: RelayRecord] {
        let raw = recordStore.load() ?? [:]
        guard raw.keys.contains(where: { Self.key($0) != $0 }) else { return raw }
        var out: [String: RelayRecord] = [:]
        for (k, r) in raw.sorted(by: { $0.key < $1.key }) {
            let n = Self.key(k)
            if let other = out[n], (other.registeredAt ?? -1) >= (r.registeredAt ?? -1) { continue }
            out[n] = r
        }
        try? recordStore.save(out)
        return out
    }

    private func update(_ relay: String, _ change: (inout RelayRecord) -> Void) {
        var all = loadRecords()
        var r = all[Self.key(relay)] ?? RelayRecord()
        change(&r)
        all[Self.key(relay)] = r
        try? recordStore.save(all)
    }

    /// The form relays are compared and stored in (§6.8, as proto/go/msg
    /// `NormalizeRelayURL`): lower-case scheme and host, default port dropped, no
    /// trailing slash; the path keeps its case.
    static func key(_ relay: String) -> String { RelayURL.normalize(relay) }

    // MARK: steps

    private func fetchInfo(_ relay: URL) async -> Result<RelayInfo, RelayWarning> {
        do {
            let info = try await makeClient(relay).info()
            update(relay.absoluteString) { $0.info = info; $0.infoAt = now() }
            return .success(info)
        } catch {
            return .failure(.unreachable)
        }
    }

    private func needsRegistration(_ relay: String, token: String?) -> Bool {
        guard let token, !token.isEmpty else { return false }
        guard let r = record(for: relay), r.registeredToken == token, let at = r.registeredAt else { return true }
        return now() - at >= Self.refreshInterval
    }

    private func markRegistered(_ relay: URL, token: String) {
        update(relay.absoluteString) { $0.registeredToken = token; $0.registeredAt = now() }
    }

    /// `POST /v1/phones`; on 409 (and if `allowClaim`) runs the §6.5 reclaim.
    private func register(_ relay: URL, token: String, allowClaim: Bool) async -> RelayWarning? {
        do {
            try await makeClient(relay).register(token: token, env: env, topic: topic)
            markRegistered(relay, token: token)
            return nil
        } catch .tokenInUse where allowClaim && claimInbox != nil {
            return await reclaim(relay, token: token)
        } catch .unreachable {
            return .unreachable
        } catch .http(let s) where s >= 500 {
            return .unreachable
        } catch {
            return .registrationFailed(error)
        }
    }

    /// §6.5 "Reclaiming a token": claim → wait for the background push carrying
    /// `silo_claim.nonce` → confirm. At most 3 claims per hour per relay.
    private func reclaim(_ relay: URL, token: String) async -> RelayWarning? {
        guard let inbox = claimInbox else { return .registrationFailed(.tokenInUse) }
        let relayString = relay.absoluteString
        let t = now()
        let recent = (record(for: relayString)?.claimAttempts ?? []).filter { t - $0 < 3600 }
        guard recent.count < Self.maxClaimsPerHour else { return .registrationFailed(.tokenInUse) }
        update(relayString) { $0.claimAttempts = recent + [t] }

        progress?(.started(relay: relayString))
        inbox.reset()
        let client = makeClient(relay)
        do {
            try await client.claim(token: token, env: env, topic: topic)
        } catch {
            let w: RelayWarning = (error == .unreachable) ? .unreachable : .registrationFailed(error)
            progress?(.failed(relay: relayString, w))
            return w
        }
        guard let nonce = await inbox.wait(timeout: claimTimeout) else {
            progress?(.gaveUp(relay: relayString))
            return .claimTimedOut
        }
        do {
            try await client.confirmClaim(nonce: nonce)
        } catch {
            let w: RelayWarning = (error == .forbidden) ? .claimRejected : (error == .unreachable ? .unreachable : .registrationFailed(error))
            progress?(.failed(relay: relayString, w))
            return w
        }
        markRegistered(relay, token: token)
        progress?(.succeeded(relay: relayString))
        return nil
    }

    private func grant(for desktopID: String) -> Grant? {
        try? Grant.sign(phone: identity, desktopID: desktopID, iat: now())
    }

    // MARK: public operations

    /// Fetches and remembers `GET /v1/info` (desktop detail screen).
    public func refreshInfo(relay: URL) async -> RelayInfo? {
        try? await fetchInfo(relay).get()
    }

    /// §5 step 2: `GET /v1/info`; if the relay can push to this app, register the
    /// token (when APNs has delivered one) and sign a grant for the desktop.
    /// Never throws: failures come back as a warning and no grant. A 409 is not
    /// reclaimed here (that waits for a push); the next `sync` does it.
    public func prepare(relay: URL?, desktopID: String, token: String?) async -> RelayPairingResult {
        guard let relay else { return RelayPairingResult(warning: .noRelay) }
        let info: RelayInfo
        switch await fetchInfo(relay) {
        case let .success(i): info = i
        case let .failure(w): return RelayPairingResult(warning: w)
        }
        guard info.canNotify(topic: topic) else { return RelayPairingResult(info: info, warning: .cannotNotify) }
        if let token, needsRegistration(relay.absoluteString, token: token),
           let w = await register(relay, token: token, allowClaim: false) {
            return RelayPairingResult(info: info, warning: w)
        }
        return RelayPairingResult(grant: grant(for: desktopID), info: info, warning: nil)
    }

    /// Registers the token at every relay in use (every desktop's primary and
    /// backups, §6.8) when it changed or is older than 30 days (reclaiming it on
    /// 409), and issues grants to desktops that lack one (retrying earlier
    /// failures): a desktop gets a grant when at least one of its relays can
    /// notify this app and has the token (a grant names no relay, §6.8). Relays
    /// that cannot notify this app are not registered at. Relays are only
    /// contacted when something is due.
    public func sync(desktops: [DesktopRecord], token: String?, forceRegister: Bool = false) async -> RelaySyncResult {
        var result = RelaySyncResult()
        var urls: [String: URL] = [:]
        for d in desktops {
            for u in d.relayURLs where urls[Self.key(u.absoluteString)] == nil { urls[Self.key(u.absoluteString)] = u }
        }
        let hasToken = token.map { !$0.isEmpty } == true
        /// Per relay contacted: nil = ready to carry pushes for a new grant, else why not.
        var outcome: [String: RelayWarning?] = [:]
        for (key, relay) in urls.sorted(by: { $0.key < $1.key }) {
            let lacking = desktops.contains { $0.grant == nil && $0.relays.contains { Self.key($0) == key } }
            let mustRegister = hasToken && (forceRegister || needsRegistration(key, token: token))
            guard lacking || mustRegister else { continue }
            outcome[key] = await ready(relay, freshInfo: lacking, register: mustRegister ? token : nil)
        }
        for var d in desktops where d.grant == nil {
            let keys = d.relays.map(Self.key)
            if keys.contains(where: { outcome[$0] == .some(nil) }) {
                d.grant = grant(for: d.id)
                if d.grant != nil { result.updated.append(d) }
            } else if let w = keys.lazy.compactMap({ outcome[$0] ?? nil }).first {
                result.warnings[d.id] = w // the first relay's reason, primary first
            }
        }
        return result
    }

    /// `GET /v1/info` (fresh when a desktop waits for a grant, else the cached one
    /// if any) and, if the relay can notify this app, the registration when due.
    private func ready(_ relay: URL, freshInfo: Bool, register token: String?) async -> RelayWarning? {
        let info: RelayInfo
        if !freshInfo, let cached = record(for: relay.absoluteString)?.info {
            info = cached
        } else {
            switch await fetchInfo(relay) {
            case .failure(let w): return w
            case .success(let i): info = i
            }
        }
        guard info.canNotify(topic: topic) else { return .cannotNotify }
        if let token { return await register(relay, token: token, allowClaim: true) }
        return nil
    }

    /// §6.5, §6.8: revoke the desktop's grants at every relay it uses; each one is
    /// queued if that fails transiently. `before = now + 1`, so a grant issued this
    /// second is revoked too (the relay compares `iat < before`).
    public func unpaired(_ desktop: DesktopRecord) async {
        let t = now() + 1
        for relay in desktop.relays {
            await revoke(PendingRevocation(relay: relay, desktop: desktop.id, before: t))
        }
    }

    /// Queues a grant revocation without a network call (e.g. from the
    /// notification extension); the app's `flushRevocations` delivers it.
    public static func enqueueRevocation(container: AppGroupContainer, relay: String, desktop: String, before: Int64) {
        let store = JSONFileStore<[PendingRevocation]>(url: container.root.appendingPathComponent("revocations.json"))
        var q = (store.load() ?? []).filter { !(key($0.relay) == key(relay) && $0.desktop == desktop) }
        q.append(PendingRevocation(relay: relay, desktop: desktop, before: before))
        try? store.save(q)
    }

    /// Retries queued revocations (call on activation / connectivity).
    public func flushRevocations() async {
        let queued = pendingRevocations
        guard !queued.isEmpty else { return }
        try? revocationStore.save([])
        for r in queued { await revoke(r) }
    }

    private func revoke(_ r: PendingRevocation) async {
        guard let url = URL(string: r.relay) else { return }
        do {
            try await makeClient(url).revoke(desktop: r.desktop, before: r.before)
        } catch {
            let transient: Bool = switch error {
            case .unreachable, .rateLimited: true
            case .http(let s): s >= 500
            default: false
            }
            guard transient else { return }
            var q = pendingRevocations.filter { !(Self.key($0.relay) == Self.key(r.relay) && $0.desktop == r.desktop) }
            q.append(r)
            try? revocationStore.save(q)
        }
    }

    // MARK: unregistering (§6.5)

    /// §6.5: relays registered at in the last 10 minutes are skipped by
    /// `cleanupUnused`, so a pairing in progress keeps its registration.
    public static let unregisterGrace: Int64 = 600

    /// §6.5 "Unregistering": `DELETE /v1/phones` at every relay this phone is
    /// registered at that no desktop in `desktops` (confirmed or not) uses, and
    /// that was registered more than 10 minutes ago. Records of unused relays the
    /// phone is not registered at (info cache only) are dropped without a call.
    /// Transient failures keep the record, so the next call retries.
    /// Returns the relays that are done with (unregistered, or rejected for good).
    @discardableResult
    public func cleanupUnused(desktops: [DesktopRecord]) async -> [String] {
        let used = Set(desktops.flatMap(\.relays).map(Self.key))
        let all = loadRecords()
        var done: [String] = []
        for (relay, r) in all.sorted(by: { $0.key < $1.key }) where !used.contains(Self.key(relay)) {
            guard r.registeredToken != nil else { removeRecord(relay); continue }
            guard now() - (r.registeredAt ?? 0) > Self.unregisterGrace else { continue }
            if await unregister(relay) { done.append(relay) }
        }
        return done
    }

    /// Forgets one relay by hand, regardless of the 10-minute guard: unregisters if
    /// registered, then drops its record. The caller makes sure no desktop uses it
    /// (unpairing them first). Returns false on a transient failure (the record is
    /// kept and `cleanupUnused` retries it).
    public func forget(relay raw: String) async -> Bool {
        let relay = Self.key(raw)
        guard let r = record(for: relay) else { return true }
        guard r.registeredToken != nil else { removeRecord(relay); return true }
        return await unregister(relay)
    }

    /// `DELETE /v1/phones`. `200` / `404`: the registration and every grant are gone,
    /// so the record and queued revocations for that relay are dropped. Other final
    /// `4xx`: the record is dropped (no endless retries), but queued revocations stay,
    /// since the grants are not known to be gone. Transient: kept, returns false.
    private func unregister(_ relay: String) async -> Bool {
        guard let url = URL(string: relay) else { removeRecord(relay); return true }
        do {
            try await makeClient(url).unregister()
        } catch .http(404) {
            // already gone
        } catch {
            let transient: Bool = switch error {
            case .unreachable, .rateLimited, .badResponse: true
            case .http(let s): s >= 500
            default: false
            }
            if transient { return false }
            removeRecord(relay)
            return true
        }
        removeRecord(relay)
        let q = pendingRevocations
        let kept = q.filter { Self.key($0.relay) != Self.key(relay) }
        if kept.count != q.count { try? revocationStore.save(kept) }
        return true
    }

    private func removeRecord(_ relay: String) {
        var all = loadRecords()
        guard all.removeValue(forKey: Self.key(relay)) != nil else { return }
        try? recordStore.save(all)
    }

    /// Relays shown in Settings: every relay a desktop uses (primary or backup) or
    /// this phone is registered at, sorted by host.
    public func knownRelays(desktops: [DesktopRecord]) -> [KnownRelay] {
        var byRelay: [String: [DesktopRecord]] = [:]
        for d in desktops {
            for key in Set(d.relays.map(Self.key)) { byRelay[key, default: []].append(d) }
        }
        let registered = Set(registeredRelays)
        let urls = Set(byRelay.keys).union(registered)
        return urls.map { url in
            KnownRelay(url: url, host: URL(string: url)?.host ?? url, registered: registered.contains(url),
                       usedBy: (byRelay[url] ?? []).sorted { ($0.name, $0.id) < ($1.name, $1.id) })
        }
        .sorted { ($0.host, $0.url) < ($1.host, $1.url) }
    }

    /// "Reset Silo": `DELETE /v1/phones` at every relay in use, then forget relay
    /// state and queued revocations. Returns the relays whose registration could
    /// not be deleted (404 counts as deleted). Unless `force`, those keep their
    /// records so a later reset (same identity) can still delete them; the
    /// caller must not discard the identity while any remain.
    @discardableResult
    public func reset(desktops: [DesktopRecord], force: Bool = false) async -> [String] {
        var relays = Set(desktops.flatMap(\.relays).map(Self.key))
        relays.formUnion(registeredRelays)
        var failed: [String] = []
        for relay in relays.sorted() {
            guard let url = URL(string: relay) else { continue }
            do {
                try await makeClient(url).unregister()
            } catch .http(404) {
                // Not registered there (anymore): nothing to delete.
            } catch {
                failed.append(relay)
            }
        }
        if failed.isEmpty || force {
            try? recordStore.save([:])
            try? revocationStore.save([])
        } else {
            let keep = Set(failed)
            try? recordStore.save(loadRecords().filter { keep.contains($0.key) })
        }
        return failed
    }
}
