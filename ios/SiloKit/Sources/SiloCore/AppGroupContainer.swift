import CryptoKit
import Foundation
import SiloKeys
import SiloProtocol

/// Files shared between the app and the Notification Service Extension, in the
/// app-group container. Everything here is public data or short-lived request
/// data; secrets live in the keychain. Files use
/// `completeUntilFirstUserAuthentication` so the NSE can work on a locked phone.
public struct AppGroupContainer: Sendable {
    public let root: URL

    public init(root: URL) { self.root = root }

    /// The app-group container, or the app's Application Support directory when
    /// the group is unavailable (unsigned simulator builds).
    public static func shared(groupID: String?) -> AppGroupContainer {
        let fm = FileManager.default
        let base = groupID.flatMap { fm.containerURL(forSecurityApplicationGroupIdentifier: $0) }
            ?? fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let root = base.appendingPathComponent("Silo", isDirectory: true)
        try? fm.createDirectory(at: root, withIntermediateDirectories: true)
        return AppGroupContainer(root: root)
    }

    public var desktops: JSONFileStore<[DesktopRecord]> { .init(url: root.appendingPathComponent("desktops.json")) }
    public var keyIndex: JSONFileStore<[KeyIndexEntry]> { .init(url: root.appendingPathComponent("keys.json")) }
    public var pending: PendingRequestStore { .init(directory: root.appendingPathComponent("requests", isDirectory: true)) }
    public var replayCache: ReplayCache { ReplayCache(fileURL: root.appendingPathComponent("replay.json")) }

    /// Brings the key list for notifications in step with the keychain. Keys
    /// outlive a deleted app but this file doesn't, so after a reinstall it is
    /// written again from the keys still there.
    public func updateKeyIndex(_ keys: [SSHKey]) {
        let entries = keys.map(KeyIndexEntry.init)
        if entries != keyIndex.load() { try? keyIndex.save(entries) }
    }
}

public struct JSONFileStore<Value: Codable & Sendable>: Sendable {
    public let url: URL

    public func load() -> Value? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(Value.self, from: d)
    }

    public func save(_ value: Value) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(value).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}

extension JSONFileStore where Value == [DesktopRecord] {
    public func load() -> [DesktopRecord] { (load() as [DesktopRecord]?) ?? [] }
}

extension JSONFileStore where Value == [KeyIndexEntry] {
    public func load() -> [KeyIndexEntry] { (load() as [KeyIndexEntry]?) ?? [] }
}

/// One file per pending request. File names are SHA-256 of the (desktop-chosen)
/// request id, so ids can never escape the directory.
public struct PendingRequestStore: Sendable {
    public let directory: URL

    func url(for id: String) -> URL {
        let name = SHA256.hash(data: Data(id.utf8)).map { String(format: "%02x", $0) }.joined()
        return directory.appendingPathComponent(name + ".json")
    }

    public func save(_ r: PendingRequest) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try JSONEncoder().encode(r).write(to: url(for: r.id), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    public func get(id: String) throws -> PendingRequest? {
        guard let d = try? Data(contentsOf: url(for: id)) else { return nil }
        return try JSONDecoder().decode(PendingRequest.self, from: d)
    }

    public func delete(id: String) { try? FileManager.default.removeItem(at: url(for: id)) }

    /// Deletes every stored request from one desktop (unpair, decline).
    public func deleteAll(desktopID: String) {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) else { return }
        for f in files where f.pathExtension == "json" {
            if let d = try? Data(contentsOf: f), let r = try? JSONDecoder().decode(PendingRequest.self, from: d), r.desktopID != desktopID {
                continue
            }
            try? fm.removeItem(at: f) // from that desktop, or unreadable
        }
    }

    /// Unexpired requests, oldest first; expired or unreadable files are removed.
    public func all(now: Int64) throws -> [PendingRequest] {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) else { return [] }
        var out: [PendingRequest] = []
        for f in files where f.pathExtension == "json" {
            guard let d = try? Data(contentsOf: f), let r = try? JSONDecoder().decode(PendingRequest.self, from: d),
                  !r.isExpired(now: now)
            else { try? fm.removeItem(at: f); continue }
            out.append(r)
        }
        return out.sorted { ($0.receivedAt, $0.id) < ($1.receivedAt, $1.id) }
    }
}

/// §6.3 notices the NSE could not fetch in its time budget; the app fetches
/// them when it becomes active. Kept for the relay stash lifetime (+ margin).
public struct StoredNotice: Codable, Hashable, Sendable {
    public var notice: FetchNotice
    public var receivedAt: Int64
}

extension AppGroupContainer {
    static let noticeLifetime: Int64 = 150

    var noticeStore: JSONFileStore<[StoredNotice]> { .init(url: root.appendingPathComponent("notices.json")) }

    public func savePendingNotice(_ notice: FetchNotice, now: Int64) throws {
        var all = (noticeStore.load() ?? []).filter { now - $0.receivedAt < Self.noticeLifetime && $0.notice.id != notice.id }
        all.append(StoredNotice(notice: notice, receivedAt: now))
        try noticeStore.save(Array(all.suffix(32)))
    }

    public func pendingNotices(now: Int64) -> [FetchNotice] {
        (noticeStore.load() ?? []).filter { now - $0.receivedAt < Self.noticeLifetime }.map(\.notice)
    }

    public func removePendingNotice(id: String) {
        let all = (noticeStore.load() ?? []).filter { $0.notice.id != id }
        try? noticeStore.save(all)
    }
}

// MARK: pairing confirmation (§5)

extension AppGroupContainer {
    /// §5: an unconfirmed desktop is removed after 10 minutes without an answer.
    public static let unconfirmedLifetime: TimeInterval = 600

    public func saveDesktop(_ d: DesktopRecord) throws {
        var all = desktops.load()
        // The id is derived from the computer's keys, so the user's name for it still applies.
        var d = d
        d.customName = all.first { $0.id == d.id }?.customName
        all.removeAll { $0.id == d.id }
        all.append(d)
        try desktops.save(all)
        // A fresh pairing supersedes a pending pair_revoke to the same desktop,
        // and anything kept from an earlier attempt.
        removeTombstone(id: d.id)
        dropHeldRelayUpdate(desktopID: d.id)
        revokeTimedGrants { $0.desktopID == d.id }
    }

    /// Replaces a stored desktop in place (e.g. after a `relay_update`, §4.6).
    /// Unlike `saveDesktop`, a desktop that is no longer stored is not re-added.
    public func replaceDesktop(_ d: DesktopRecord) throws {
        var all = desktops.load()
        guard let i = all.firstIndex(where: { $0.id == d.id }) else { return }
        // `d` may have been read before the user renamed it.
        let customName = all[i].customName
        all[i] = d
        all[i].customName = customName
        try desktops.save(all)
    }

    public static let desktopNameLimit = 40

    /// The user's own name for a desktop, on this phone only. Empty, or the
    /// computer's own name, removes it.
    public func renameDesktop(id: String, to name: String) throws {
        var all = desktops.load()
        guard let i = all.firstIndex(where: { $0.id == id }) else { return }
        let line = name.components(separatedBy: .newlines).joined(separator: " ").trimmingCharacters(in: .whitespaces)
        let short = String(line.prefix(Self.desktopNameLimit)).trimmingCharacters(in: .whitespaces)
        all[i].customName = short.isEmpty || short == all[i].name ? nil : short
        try desktops.save(all)
    }

    /// A `phone_update` with the current features reached the desktop at `now`.
    public func markFeaturesAnnounced(desktopID: String, now: Date = Date()) {
        guard var d = desktops.load().first(where: { $0.id == desktopID }) else { return }
        d.announcedFeatures = PhoneFeature.supported
        d.featuresAnnouncedAt = now
        try? replaceDesktop(d)
    }

    /// The pairing is confirmed (direct `200` or `pair_ack`). A `relay_update` that
    /// arrived before (§6.8) is applied now, so the app runs the relay-change flow
    /// (the record is then `isRelayChangePending`); `now` is the revocation time
    /// for relays that left the list.
    public func markConfirmed(desktopID: String, now: Date = Date()) {
        let all = desktops.load().map { d -> DesktopRecord in
            var d = d
            if d.id == desktopID { d.confirmed = true }
            return d
        }
        try? desktops.save(all)
        applyHeldRelayUpdate(desktopID: desktopID, now: now)
    }

    /// Forgets a desktop and its stored requests (decline, timeout, `pair_revoke` from it).
    public func removeDesktop(id: String) {
        try? desktops.save(desktops.load().filter { $0.id != id })
        revokeTimedGrants { $0.desktopID == id }
        pending.deleteAll(desktopID: id)
        forgetActivity(desktopID: id)
        dropHeldRelayUpdate(desktopID: id)
    }

    /// Requests stay approvable only while their desktop is paired and confirmed;
    /// a lookup by id (e.g. from a notification tap) must not bypass that.
    public func trustedPendingRequest(id: String) -> PendingRequest? {
        guard let p = try? pending.get(id: id),
              desktops.load().contains(where: { $0.id == p.desktopID && $0.isConfirmed })
        else { return nil }
        return p
    }

    /// Removes unconfirmed desktops older than 10 minutes; returns them.
    @discardableResult
    public func pruneUnconfirmed(now: Date = Date()) -> [DesktopRecord] {
        let all = desktops.load()
        let stale = all.filter { !$0.isConfirmed && now.timeIntervalSince($0.pairedAt) > Self.unconfirmedLifetime }
        if !stale.isEmpty { try? desktops.save(all.filter { d in !stale.contains { $0.id == d.id } }) }
        for d in stale { dropHeldRelayUpdate(desktopID: d.id) }
        return stale
    }

    /// Pending requests that may be shown as approvable: only from desktops that are
    /// still paired and confirmed (§4.1). Others are deleted.
    public func approvableRequests(now: Int64) throws -> [PendingRequest] {
        let trusted = Set(desktops.load().filter(\.isConfirmed).map(\.id))
        return try pending.all(now: now).filter { p in
            if trusted.contains(p.desktopID) { return true }
            pending.delete(id: p.id)
            return false
        }
    }
}

public enum PairingOutcome: Equatable, Sendable {
    /// `200 {"paired":true}` or `pair_ack` paired.
    case confirmed
    /// `403` or `pair_ack` declined.
    case declined
    /// `408`: not confirmed in time.
    case timedOut
    /// Delivered via the relay: the answer comes as a `pair_ack` push.
    case awaitingAck
    /// Not delivered / rejected otherwise.
    case failed

    public var message: String? {
        switch self {
        case .declined: String(localized: "pairing.declined", defaultValue: "Pairing was declined on the computer")
        case .timedOut: String(localized: "pairing.timeout", defaultValue: "Pairing was not confirmed on the computer in time")
        case .failed: String(localized: "pairing.failed", defaultValue: "Could not reach the desktop over Tailscale or the relay.")
        case .confirmed, .awaitingAck: nil
        }
    }
}

/// §5 step 6: the phone learns the computer's decision.
public enum PairingConfirmation {
    public static func outcome(_ direct: Result<DeliveryOutcome, DeliveryError>) -> PairingOutcome {
        switch direct {
        case let .success(o) where o.viaRelay: .awaitingAck
        case let .success(o) where o.status == 200: .confirmed
        case .success: .awaitingAck
        case .failure(.rejected(status: 403)): .declined
        case .failure(.rejected(status: 408)): .timedOut
        case .failure: .failed
        }
    }

    public static func apply(_ outcome: PairingOutcome, desktopID: String, container: AppGroupContainer) {
        switch outcome {
        case .confirmed: container.markConfirmed(desktopID: desktopID)
        case .declined, .timedOut, .failed: container.removeDesktop(id: desktopID)
        case .awaitingAck: break
        }
    }
}

// MARK: relay changes (§4.6, §6.8)

/// §6.8: a verified, valid `relay_update` from a desktop whose pairing isn't
/// confirmed yet (it overtook the `pair_ack`). Kept, newest only, until the
/// pairing is confirmed (then applied) or dropped (declined, expired, removed).
public struct HeldRelayUpdate: Codable, Hashable, Sendable {
    /// The validated list, primary first (empty = no relay).
    public var relays: [String]
    /// `reply.endpoints`; replaces the stored ones when non-empty.
    public var endpoints: [String]?
    /// Envelope `ts`.
    public var ts: Int64
}

extension AppGroupContainer {
    var heldRelayUpdateStore: JSONFileStore<[String: HeldRelayUpdate]> {
        .init(url: root.appendingPathComponent("held-relay-updates.json"))
    }

    public func heldRelayUpdate(desktopID: String) -> HeldRelayUpdate? { heldRelayUpdateStore.load()?[desktopID] }

    /// The caller checks that it is newer than the one already kept.
    func holdRelayUpdate(_ u: HeldRelayUpdate, desktopID: String) throws {
        var all = heldRelayUpdateStore.load() ?? [:]
        all[desktopID] = u
        try heldRelayUpdateStore.save(all)
    }

    /// Applies the update kept for this desktop if its pairing is confirmed by now
    /// (§6.8); returns the record after applying it. `now` dates the revocations.
    @discardableResult
    public func applyHeldRelayUpdate(desktopID: String, now: Date = Date()) -> DesktopRecord? {
        guard let held = heldRelayUpdate(desktopID: desktopID),
              let d = desktops.load().first(where: { $0.id == desktopID }), d.isConfirmed
        else { return nil }
        dropHeldRelayUpdate(desktopID: desktopID)
        guard held.ts > d.relayUpdatedAt ?? 0 else { return nil }
        return try? applyRelayUpdate(to: d, relays: held.relays, endpoints: held.endpoints, ts: held.ts,
                                     revokeBefore: Int64(now.timeIntervalSince1970) + 1)
    }

    /// App activation: applies updates kept for desktops that were confirmed without
    /// seeing them (the extension kept one just after the app confirmed the pairing).
    @discardableResult
    public func applyHeldRelayUpdates(now: Date = Date()) -> [DesktopRecord] {
        (heldRelayUpdateStore.load() ?? [:]).keys.sorted().compactMap { applyHeldRelayUpdate(desktopID: $0, now: now) }
    }

    func dropHeldRelayUpdate(desktopID: String) {
        guard var all = heldRelayUpdateStore.load(), all.removeValue(forKey: desktopID) != nil else { return }
        try? heldRelayUpdateStore.save(all)
    }

    /// §4.6 "Applies it": stores the relay list and the endpoints (when given),
    /// drops the grant, marks the move pending for the app, and queues grant
    /// revocations at relays that left the list. Returns the stored record.
    func applyRelayUpdate(to desktop: DesktopRecord, relays: [String], endpoints: [String]?, ts: Int64,
                          revokeBefore: Int64) throws -> DesktopRecord {
        var updated = desktop
        updated.setRelays(relays)
        if let endpoints, !endpoints.isEmpty { updated.endpoints = endpoints }
        updated.grant = nil
        updated.relayUpdatedAt = ts
        updated.relayChangePending = true
        try replaceDesktop(updated)

        let kept = Set(relays.map(RelayManager.key))
        for old in desktop.relays where !old.isEmpty && !kept.contains(RelayManager.key(old)) {
            RelayManager.enqueueRevocation(container: self, relay: old, desktop: desktop.id, before: revokeBefore)
        }
        return updated
    }
}

// MARK: unpairing (§4.5)

/// What's kept of an unpaired desktop: only enough to deliver `pair_revoke`.
/// Never used to verify or accept anything from that desktop.
public struct Tombstone: Codable, Hashable, Sendable {
    public var id: String
    public var kem: Data
    public var sig: Data
    public var endpoints: [String]
    public var relay: String?
    /// §6.8 backup relays (absent in tombstones from older builds).
    public var backupRelays: [String]?
    public var unpairedAt: Date

    /// Every relay, primary first: `pair_revoke` goes through each in order.
    public var relays: [String] { relay.map { [$0] + (backupRelays ?? []) } ?? [] }
}

extension AppGroupContainer {
    var tombstoneStore: JSONFileStore<[Tombstone]> { .init(url: root.appendingPathComponent("tombstones.json")) }

    public var tombstones: [Tombstone] { tombstoneStore.load() ?? [] }

    func saveTombstones(_ t: [Tombstone]) { try? tombstoneStore.save(t) }

    /// "Reset Silo": the old identity can't sign retries, so pending revokes are dropped.
    public func clearTombstones() { saveTombstones([]) }

    func removeTombstone(id: String) {
        let t = tombstones
        if t.contains(where: { $0.id == id }) { saveTombstones(t.filter { $0.id != id }) }
    }

    /// Phone-initiated unpair: forget the desktop and its requests now, keep a tombstone.
    @discardableResult
    public func unpair(desktopID: String, now: Date = Date()) -> Tombstone? {
        guard let d = desktops.load().first(where: { $0.id == desktopID }) else { return nil }
        removeDesktop(id: desktopID)
        let t = Tombstone(id: d.id, kem: d.kem, sig: d.sig, endpoints: d.endpoints, relay: d.relay,
                          backupRelays: d.backupRelays, unpairedAt: now)
        saveTombstones(tombstones.filter { $0.id != d.id } + [t])
        return t
    }
}

public enum UnpairText {
    public static func unpairedByDesktop(_ name: String) -> String {
        String(localized: "unpair.by_desktop", defaultValue: "\(name) unpaired this iPhone")
    }
}

/// §4.6 texts (notification extension and app banner).
public enum RelayChangeText {
    public static func notificationTitle(_ name: String) -> String {
        String(localized: "relay.changed.title", defaultValue: "\(name) changed its relay")
    }

    public static func notificationBody(_ name: String) -> String {
        String(localized: "relay.changed.body", defaultValue: "Open Silo to keep receiving requests from \(name).")
    }

    /// §6.8: a `relay_update` arrived before the pairing was confirmed (kept for then).
    public static func heldNotificationBody(_ name: String) -> String {
        String(localized: "relay.held.body", defaultValue: "Open Silo to finish setting up \(name).")
    }

    /// App banner once the move is applied; `host` nil = the desktop stopped using a relay.
    public static func banner(_ name: String, host: String?) -> String {
        if let host {
            String(localized: "relay.changed.banner", defaultValue: "\(name) moved to relay \(host)")
        } else {
            String(localized: "relay.changed.banner.none", defaultValue: "\(name) stopped using a relay")
        }
    }
}

/// Delivers `pair_revoke` for tombstones (§4.5): endpoints then each relay; `2xx` or a
/// final `4xx` (incl. `401`/`404` "already unknown") ends it; transient failures
/// are retried on later runs, re-sealed with a fresh id and timestamp, for 7 days.
public enum TombstoneDelivery {
    public typealias Deliver = @Sendable (Envelope, DeliveryTarget) async throws(DeliveryError) -> DeliveryOutcome
    public static let lifetime: TimeInterval = 7 * 86_400

    public static func run(identity: any TransportIdentity, container: AppGroupContainer, deliver: Deliver, now: Date = Date()) async {
        for t in container.tombstones {
            guard now.timeIntervalSince(t.unpairedAt) <= lifetime else {
                container.removeTombstone(id: t.id) // give up after 7 days
                continue
            }
            guard let peer = try? Peer(kem: t.kem, sig: t.sig), peer.id == t.id,
                  let env = try? EnvelopeCrypto.seal(JSONEncoder.silo.encode(PairRevoke()), kind: .pairRevoke, id: DeviceID.random(),
                                                     from: identity, to: peer, now: Int64(now.timeIntervalSince1970))
            else { container.removeTombstone(id: t.id); continue }
            let target = DeliveryTarget(endpoints: t.endpoints.compactMap(URL.init(string:)),
                                        relays: t.relays.compactMap(URL.init(string:)), desktopID: t.id)
            do {
                _ = try await deliver(env, target)
                container.removeTombstone(id: t.id)
            } catch .rejected {
                container.removeTombstone(id: t.id) // 401/404 = already unknown; other 4xx are final too
            } catch {
                continue // unreachable / 5xx: retry later
            }
        }
    }
}
