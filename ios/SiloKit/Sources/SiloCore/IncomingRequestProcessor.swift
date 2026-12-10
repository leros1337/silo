import Foundation
import SiloProtocol

public enum IncomingError: Error, Equatable, Sendable {
    case noPayload
    case unexpectedKind
    case unknownDesktop
    case envelope(EnvelopeError)
    case badRequest
    case expired
    /// §6.3: notice not addressed to this phone, or unusable id.
    case noticeMismatch
    /// §6.3: the envelope could not be fetched (or did not match the notice).
    case fetchFailed
    /// §4.1: sign requests from desktops whose pairing isn't confirmed are dropped.
    case unconfirmedDesktop
    /// §4.6: a `relay_update` whose envelope `ts` is not newer than the last applied one
    /// (an older move delivered late); ignored, nothing changes.
    case staleRelayUpdate
}

/// What an incoming push carried.
public enum IncomingResult: Sendable {
    case request(PendingRequest)
    /// §5 step 6 `pair_ack`: the desktop record after applying it (removed if declined).
    case pairing(DesktopRecord, PairAck.Status)
    /// §4.5 `pair_revoke` from the desktop: it was removed (the app shows a banner).
    case revoked(DesktopRecord)
    /// §4.6 `relay_update`: the desktop record after applying it, and its relays
    /// before (primary first; empty if it had none). The app registers / grants /
    /// sends `phone_update` next.
    case relayChanged(DesktopRecord, previousRelays: [String])
    /// §6.8: a valid `relay_update` from a desktop whose pairing isn't confirmed yet
    /// (it overtook the `pair_ack`): kept, and applied once the pairing is confirmed.
    case relayUpdateHeld(DesktopRecord)
}

/// Fetches a sealed envelope for a notice from a target (DeliveryClient.fetch in production).
public typealias EnvelopeFetch = @Sendable (FetchNotice, DeliveryTarget) async throws -> Envelope

/// Turns an APNs payload (`"silo": {envelope}` or `"silo_fetch": {notice}`) into a
/// stored `PendingRequest`. Used by the Notification Service Extension, and by
/// the app as a fallback when the NSE did not run or failed.
///
/// Never logs payload contents.
public struct IncomingRequestProcessor: Sendable {
    let identity: any TransportIdentity
    let container: AppGroupContainer
    let replay: ReplayCache
    let now: @Sendable () -> Int64

    public init(identity: any TransportIdentity, container: AppGroupContainer, replay: ReplayCache? = nil,
                now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }) {
        self.identity = identity
        self.container = container
        self.replay = replay ?? container.replayCache
        self.now = now
    }

    /// Extracts the envelope from a push `userInfo`.
    public static func envelope(from userInfo: [AnyHashable: Any]) throws(IncomingError) -> Envelope {
        guard let obj = userInfo["silo"], JSONSerialization.isValidJSONObject(obj),
              let data = try? JSONSerialization.data(withJSONObject: obj)
        else { throw .noPayload }
        do { return try Envelope.decode(data) } catch { throw .envelope(error) }
    }

    /// Extracts a §6.3 fetch notice (`"silo_fetch"`) from a push `userInfo`.
    public static func fetchNotice(from userInfo: [AnyHashable: Any]) -> FetchNotice? {
        guard let obj = userInfo["silo_fetch"], JSONSerialization.isValidJSONObject(obj),
              let data = try? JSONSerialization.data(withJSONObject: obj)
        else { return nil }
        return try? JSONDecoder().decode(FetchNotice.self, from: data)
    }

    public func process(userInfo: [AnyHashable: Any]) throws(IncomingError) -> PendingRequest {
        try process(envelope: Self.envelope(from: userInfo))
    }

    /// Inline `silo` envelope: a sign request or a `pair_ack`.
    public func handle(userInfo: [AnyHashable: Any]) throws(IncomingError) -> IncomingResult {
        try handle(envelope: Self.envelope(from: userInfo))
    }

    public func handle(envelope env: Envelope) throws(IncomingError) -> IncomingResult {
        switch env.kind {
        case .signRequest: return .request(try process(envelope: env))
        case .pairAck: return try processPairAck(env)
        case .pairRevoke: return try processPairRevoke(env)
        case .relayUpdate: return try processRelayUpdate(env)
        default: throw .unexpectedKind
        }
    }

    private var currentDesktops: [DesktopRecord] {
        container.pruneUnconfirmed(now: Date(timeIntervalSince1970: TimeInterval(now())))
        return container.desktops.load()
    }

    /// §5 step 6: verified like any envelope from the (possibly unconfirmed) desktop.
    func processPairAck(_ env: Envelope) throws(IncomingError) -> IncomingResult {
        guard let desktop = currentDesktops.first(where: { $0.id == env.from }), let peer = try? desktop.peer() else {
            throw .unknownDesktop
        }
        let plaintext: Data
        do { plaintext = try EnvelopeCrypto.open(env, as: identity, from: peer, now: now(), replay: replay) } catch { throw .envelope(error) }
        guard let ack = try? JSONDecoder().decode(PairAck.self, from: plaintext) else { throw .badRequest }
        var updated = desktop
        switch ack.status {
        case .paired:
            // Also applies a relay_update that arrived first (§6.8).
            container.markConfirmed(desktopID: desktop.id, now: Date(timeIntervalSince1970: TimeInterval(now())))
            updated = container.desktops.load().first { $0.id == desktop.id } ?? updated
            updated.confirmed = true
        case .declined:
            container.removeDesktop(id: desktop.id)
        }
        return .pairing(updated, ack.status)
    }

    /// §4.5: the desktop unpaired this phone. Verified like any envelope from a
    /// currently paired desktop; then forget it and its requests, and queue the
    /// grant revocation at each of its relays for the app (the extension doesn't call relays).
    func processPairRevoke(_ env: Envelope) throws(IncomingError) -> IncomingResult {
        guard let desktop = currentDesktops.first(where: { $0.id == env.from }), let peer = try? desktop.peer() else {
            throw .unknownDesktop
        }
        let plaintext: Data
        do { plaintext = try EnvelopeCrypto.open(env, as: identity, from: peer, now: now(), replay: replay) } catch { throw .envelope(error) }
        guard (try? JSONDecoder().decode(PairRevoke.self, from: plaintext)) != nil else { throw .badRequest }
        container.removeDesktop(id: desktop.id)
        let t = now()
        for relay in desktop.relays {
            RelayManager.enqueueRevocation(container: container, relay: relay, desktop: desktop.id, before: t + 1)
        }
        return .revoked(desktop)
    }

    /// §4.6: the desktop moved to another relay (or stopped using one), or changed
    /// its backup relays (§6.8). Accepted only from a paired desktop, verified like
    /// any envelope, and only if its `ts` is newer than the last applied (or kept)
    /// `relay_update` (else `.staleRelayUpdate`). From a desktop whose pairing isn't
    /// confirmed yet it is kept (newest only) and applied on confirmation (§6.8). `relays` is checked as in
    /// §6.8 (`.badRequest` otherwise); absent, it is `[relay]` (or none).
    /// Stores the new relay list, the new endpoints (when given) and drops the
    /// grant; grant revocations at relays that left the list are queued. Only file
    /// changes: the app does the relay work and the `phone_update` (the extension
    /// doesn't call relays).
    func processRelayUpdate(_ env: Envelope) throws(IncomingError) -> IncomingResult {
        guard let desktop = currentDesktops.first(where: { $0.id == env.from }), let peer = try? desktop.peer() else {
            throw .unknownDesktop
        }
        let t = now()
        let plaintext: Data
        do { plaintext = try EnvelopeCrypto.open(env, as: identity, from: peer, now: t, replay: replay) } catch { throw .envelope(error) }
        guard let update = try? JSONDecoder().decode(RelayUpdate.self, from: plaintext),
              let relays = try? update.list() // https with a host, as in the pairing link (§5); §6.8 list rules
        else { throw .badRequest }
        guard env.ts > desktop.relayUpdatedAt ?? 0 else { throw .staleRelayUpdate }

        guard desktop.isConfirmed else {
            // §6.8: it overtook the pair_ack. Keep the newest; applied on confirmation.
            if let held = container.heldRelayUpdate(desktopID: desktop.id), env.ts <= held.ts { throw .staleRelayUpdate }
            do {
                try container.holdRelayUpdate(HeldRelayUpdate(relays: relays, endpoints: update.reply?.endpoints, ts: env.ts),
                                              desktopID: desktop.id)
            } catch { throw .badRequest }
            // The pairing may have been confirmed meanwhile (the app got the direct 200
            // after this was read as unconfirmed): then apply it now, not on a later pair_ack.
            if let applied = container.applyHeldRelayUpdate(desktopID: desktop.id, now: Date(timeIntervalSince1970: TimeInterval(t))) {
                return .relayChanged(applied, previousRelays: desktop.relays)
            }
            return .relayUpdateHeld(desktop)
        }

        let updated: DesktopRecord
        do {
            updated = try container.applyRelayUpdate(to: desktop, relays: relays, endpoints: update.reply?.endpoints,
                                                     ts: env.ts, revokeBefore: t + 1) // §6.5: before = now + 1
        } catch { throw .badRequest }
        return .relayChanged(updated, previousRelays: desktop.relays)
    }

    public func process(envelope env: Envelope) throws(IncomingError) -> PendingRequest {
        guard env.kind == .signRequest else { throw .unexpectedKind }
        guard let desktop = currentDesktops.first(where: { $0.id == env.from }),
              let peer = try? desktop.peer()
        else { throw .unknownDesktop }
        guard desktop.isConfirmed else { throw .unconfirmedDesktop }
        let t = now()
        let plaintext: Data
        do { plaintext = try EnvelopeCrypto.open(env, as: identity, from: peer, now: t, replay: replay) } catch { throw .envelope(error) }
        guard let req = try? JSONDecoder().decode(SignRequest.self, from: plaintext) else { throw .badRequest }
        guard t <= req.expires else { throw .expired }
        let pending = PendingRequest(id: env.id, desktopID: desktop.id, desktopName: desktop.name, receivedAt: t, request: req)
        do { try container.pending.save(pending) } catch { throw .badRequest }
        container.recordRequest(desktopID: desktop.id, at: Date(timeIntervalSince1970: TimeInterval(t)))
        return pending
    }

    // MARK: §6.3 fetch path

    /// Where to fetch from. The notice is unauthenticated, so its endpoints are
    /// filtered to Tailscale addresses (100.64.0.0/10, fd7a:115c:a1e0::/48),
    /// `*.ts.net` names and hosts already stored for this desktop; without usable
    /// endpoints the stored ones are used. Relay URLs never come from the notice:
    /// they are the desktop's stored relays (pairing / `relay_update`), in order.
    public func fetchTarget(for notice: FetchNotice) throws(IncomingError) -> DeliveryTarget {
        guard notice.v == 1, notice.to == identity.deviceID, FetchNotice.isSafeID(notice.id) else { throw .noticeMismatch }
        guard let desktop = currentDesktops.first(where: { $0.id == notice.from }) else { throw .unknownDesktop }
        guard desktop.isConfirmed else { throw .unconfirmedDesktop }
        let storedHosts = Set(desktop.endpoints.compactMap { URL(string: $0)?.host?.lowercased() })
        var endpoints = (notice.endpoints ?? []).compactMap { s -> URL? in
            guard PairingInvite.isDesktopEndpoint(s), let u = URL(string: s), let host = u.host?.lowercased() else { return nil }
            return storedHosts.contains(host) || TailscaleAddress.matches(host: host) ? u : nil
        }
        if endpoints.isEmpty { endpoints = desktop.endpoints.compactMap(URL.init(string:)) }
        return DeliveryTarget(endpoints: endpoints, relays: notice.relay == true ? desktop.relayURLs : [], desktopID: desktop.id)
    }

    /// Fetches the envelope named by the notice and processes it exactly like an
    /// inline envelope (verify, clock, replay, decrypt). If the request is already
    /// stored (the NSE got it first), returns the stored copy.
    public func process(notice: FetchNotice, fetch: EnvelopeFetch) async throws(IncomingError) -> PendingRequest {
        let target = try fetchTarget(for: notice)
        if let existing = try? container.pending.get(id: notice.id), existing.desktopID == notice.from {
            return existing
        }
        let env: Envelope
        do { env = try await fetch(notice, target) } catch { throw .fetchFailed }
        guard env.from == notice.from, env.to == notice.to, env.id == notice.id else { throw .fetchFailed }
        return try process(envelope: env)
    }
}

/// Tailscale address ranges: 100.64.0.0/10 (CGNAT), fd7a:115c:a1e0::/48, and MagicDNS `*.ts.net`.
enum TailscaleAddress {
    static func matches(host raw: String) -> Bool {
        let host = raw.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        if host.hasSuffix(".ts.net") { return true }
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            let b = withUnsafeBytes(of: v4.s_addr) { Array($0) } // network byte order
            return b[0] == 100 && (b[1] & 0xC0) == 64
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            let b = withUnsafeBytes(of: v6) { Array($0) }
            return Array(b[0 ..< 6]) == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]
        }
        return false
    }
}
