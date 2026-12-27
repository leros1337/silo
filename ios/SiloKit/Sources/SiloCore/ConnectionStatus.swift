import Foundation
import SiloProtocol

/// What the phone is connected through (from NWPathMonitor in the app).
public enum NetworkKind: String, Sendable, Equatable {
    case unknown, offline, wifi, cellular, wired, other
}

/// A desktop over its own endpoints (§6.1 `GET /v1/health`).
public enum DirectStatus: Sendable, Equatable {
    /// The first endpoint, in order, that answered with this desktop's id.
    case reachable(endpoint: URL, latency: Duration)
    /// It has endpoints, but none answered as this desktop.
    case unreachable
    /// Paired without endpoints.
    case noEndpoints
    /// Not checked: Tailscale is off in Settings and the desktop has a relay.
    case off
}

/// Whether the desktop holds its WebSocket at a relay (v1.1
/// `GET /v1/relay/{desktopId}/status`).
public enum RelayPresence: Sendable, Equatable {
    case connected
    case notConnected
    /// The relay answered its health check but not this question (an older relay, an error).
    case unknown
    /// The relay itself does not answer.
    case relayDown
    /// The desktop uses no relay.
    case noRelay
}

/// The desktop's presence at one of its relays.
public struct RelayPresenceAt: Sendable, Equatable {
    public var url: URL
    public var presence: RelayPresence

    public init(url: URL, presence: RelayPresence) { self.url = url; self.presence = presence }
}

extension RelayPresence {
    /// One answer for several relays (§6.8): connected if any relay says so; not
    /// connected only if every relay that answers its health check says not
    /// connected; relay down if none answers; unknown otherwise; no relay for none.
    public static func summary(_ all: [RelayPresence]) -> RelayPresence {
        guard !all.isEmpty else { return .noRelay }
        if all.contains(.connected) { return .connected }
        let healthy = all.filter { $0 != .relayDown && $0 != .noRelay }
        if healthy.isEmpty { return .relayDown }
        return healthy.allSatisfy { $0 == .notConnected } ? .notConnected : .unknown
    }
}

public struct DesktopConnection: Sendable, Equatable {
    public var direct: DirectStatus
    /// The endpoint that answered is a Tailscale address.
    public var viaTailnet: Bool
    /// Presence at each of the desktop's relays, primary first (§6.8); empty = none.
    public var relays: [RelayPresenceAt]

    public init(direct: DirectStatus, viaTailnet: Bool, relays: [RelayPresenceAt]) {
        self.direct = direct; self.viaTailnet = viaTailnet; self.relays = relays
    }

    /// Summary over every relay (`RelayPresence.summary`).
    public var relay: RelayPresence { .summary(relays.map(\.presence)) }

    /// At least one of its relays answers `GET /v1/health`.
    public var hasReachableRelay: Bool { relays.contains { $0.presence != .relayDown && $0.presence != .noRelay } }

    public var isReachableDirectly: Bool {
        if case .reachable = direct { return true }
        return false
    }
}

public struct RelayHealth: Sendable, Equatable, Identifiable {
    public var url: URL
    public var reachable: Bool
    public var id: URL { url }

    public init(url: URL, reachable: Bool) { self.url = url; self.reachable = reachable }
}

/// One round of checks: the indicator and the details sheet show it.
public struct ConnectionSnapshot: Sendable, Equatable {
    public var network: NetworkKind
    /// Every relay a confirmed desktop uses (primaries and backups), in first-use order.
    public var relays: [RelayHealth]
    /// Confirmed desktops by id.
    public var desktops: [String: DesktopConnection]
    public var checkedAt: Date

    public init(network: NetworkKind, relays: [RelayHealth], desktops: [String: DesktopConnection], checkedAt: Date) {
        self.network = network; self.relays = relays; self.desktops = desktops; self.checkedAt = checkedAt
    }

    /// The cloud (§6.8): every confirmed desktop that uses relays reaches at least
    /// one of them (`GET /v1/health`), so a dead backup alone doesn't count. False
    /// when no desktop uses a relay.
    /// Some confirmed desktop uses a relay; without one (e.g. a fresh install)
    /// there's nothing for the cloud to report.
    public var usesRelays: Bool { desktops.values.contains { !$0.relays.isEmpty } }

    public var relaysConnected: Bool {
        let using = desktops.values.filter { !$0.relays.isEmpty }
        return !using.isEmpty && using.allSatisfy(\.hasReachableRelay)
    }
}

/// The network calls behind a check; `ConnectionProbe.live` in the app, fakes in tests.
public struct ConnectionProbe: Sendable {
    /// Round trip when the endpoint answers as this desktop, else nil.
    public var desktopHealth: @Sendable (_ endpoint: URL, _ desktopID: String) async -> Duration?
    public var relayHealth: @Sendable (_ relay: URL) async -> Bool
    public var desktopPresence: @Sendable (_ relay: URL, _ desktopID: String) async -> RelayPresence

    public init(desktopHealth: @escaping @Sendable (URL, String) async -> Duration?,
                relayHealth: @escaping @Sendable (URL) async -> Bool,
                desktopPresence: @escaping @Sendable (URL, String) async -> RelayPresence) {
        self.desktopHealth = desktopHealth; self.relayHealth = relayHealth; self.desktopPresence = desktopPresence
    }

    /// Desktops through `DeliveryClient` (2 s per endpoint); relays through a
    /// `RelayClient` signed with the phone's identity.
    public static func live(delivery: DeliveryClient, identity: any TransportIdentity) -> ConnectionProbe {
        ConnectionProbe(
            desktopHealth: { await delivery.health(of: $0, desktopID: $1) },
            relayHealth: { relay in
                do { try await RelayClient(baseURL: relay, identity: identity).health(); return true } catch { return false }
            },
            desktopPresence: { relay, id in
                do {
                    return try await RelayClient(baseURL: relay, identity: identity).desktopConnected(id) ? .connected : .notConnected
                } catch {
                    return .unknown
                }
            })
    }
}

public enum ConnectionChecker {
    /// Checks confirmed desktops: each one's endpoints in order (desktops in
    /// parallel), each relay in use once (primaries and backups, §6.8), and each
    /// desktop's presence at each of its relays that answers. Offline, nothing is sent.
    /// `usesTailscale` off skips the endpoints of desktops that have a relay.
    public static func check(desktops all: [DesktopRecord], network: NetworkKind, probe: ConnectionProbe,
                             usesTailscale: Bool = true, at: Date = Date()) async -> ConnectionSnapshot {
        let desktops = all.filter(\.isConfirmed)
        var relayOrder: [String] = []
        var relayURLs: [String: URL] = [:]
        for d in desktops {
            for key in relayKeys(d) where relayURLs[key] == nil {
                guard let url = URL(string: key) else { continue }
                relayOrder.append(key); relayURLs[key] = url
            }
        }
        let online = network != .offline

        var relayUp: [String: Bool] = [:]
        if online {
            await withTaskGroup(of: (String, Bool).self) { group in
                for (key, url) in relayURLs { group.addTask { (key, await probe.relayHealth(url)) } }
                for await (key, up) in group { relayUp[key] = up }
            }
        }

        var result: [String: DesktopConnection] = [:]
        await withTaskGroup(of: (String, DesktopConnection).self) { group in
            for d in desktops {
                let relays = relayKeys(d).compactMap { key in relayURLs[key].map { ($0, relayUp[key] ?? false) } }
                group.addTask {
                    (d.id, await check(d, relays: relays, online: online, usesEndpoints: usesTailscale || relays.isEmpty, probe: probe))
                }
            }
            for await (id, c) in group { result[id] = c }
        }
        let relays = relayOrder.map { RelayHealth(url: relayURLs[$0]!, reachable: relayUp[$0] ?? false) }
        return ConnectionSnapshot(network: network, relays: relays, desktops: result, checkedAt: at)
    }

    /// The desktop's relays as keys, primary first, without duplicates.
    private static func relayKeys(_ d: DesktopRecord) -> [String] {
        var seen: Set<String> = []
        return d.relays.filter { !$0.isEmpty }.map(RelayManager.key).filter { seen.insert($0).inserted }
    }

    private static func check(_ d: DesktopRecord, relays: [(url: URL, up: Bool)], online: Bool,
                              usesEndpoints: Bool, probe: ConnectionProbe) async -> DesktopConnection {
        let endpoints = d.endpoints.filter { PairingInvite.isDesktopEndpoint($0) }.compactMap(URL.init(string:))
        var direct: DirectStatus = endpoints.isEmpty ? .noEndpoints : usesEndpoints ? .unreachable : .off
        var viaTailnet = false
        if online, usesEndpoints {
            for e in endpoints {
                if let latency = await probe.desktopHealth(e, d.id) {
                    direct = .reachable(endpoint: e, latency: latency)
                    viaTailnet = e.host.map { TailscaleAddress.matches(host: $0) } ?? false
                    break
                }
            }
        }
        var presences: [RelayPresenceAt] = []
        for r in relays {
            presences.append(RelayPresenceAt(url: r.url, presence: r.up ? await probe.desktopPresence(r.url, d.id) : .relayDown))
        }
        return DesktopConnection(direct: direct, viaTailnet: viaTailnet, relays: presences)
    }
}

/// "Connect over Tailscale" in Settings, in the app-group defaults because the
/// notification extension delivers too. On until the user turns it off.
public enum TailscaleSetting {
    static let key = "usesTailscale"

    public static func isOn(_ defaults: UserDefaults) -> Bool { defaults.object(forKey: key) as? Bool ?? true }
    public static func set(_ on: Bool, in defaults: UserDefaults) { defaults.set(on, forKey: key) }
}

// MARK: last seen

/// When this phone last heard from a desktop and last reached it. Kept in the
/// app group: the notification extension records requests too.
public struct DesktopActivity: Codable, Sendable, Equatable {
    /// The last `sign_request` from the desktop that this phone accepted.
    public var lastRequest: Date?
    /// The last envelope this phone delivered to it (a response or an update).
    public var lastDelivery: Date?
    /// That delivery went through the relay rather than straight to the desktop.
    public var lastDeliveryViaRelay: Bool?

    public init(lastRequest: Date? = nil, lastDelivery: Date? = nil, lastDeliveryViaRelay: Bool? = nil) {
        self.lastRequest = lastRequest; self.lastDelivery = lastDelivery; self.lastDeliveryViaRelay = lastDeliveryViaRelay
    }
}

extension AppGroupContainer {
    var activityStore: JSONFileStore<[String: DesktopActivity]> { .init(url: root.appendingPathComponent("activity.json")) }

    public func activities() -> [String: DesktopActivity] { activityStore.load() ?? [:] }

    public func activity(desktopID: String) -> DesktopActivity? { activities()[desktopID] }

    public func recordRequest(desktopID: String, at: Date) {
        updateActivity(desktopID) { $0.lastRequest = max(at, $0.lastRequest ?? at) }
    }

    public func recordDelivery(desktopID: String, viaRelay: Bool, at: Date) {
        updateActivity(desktopID) { a in
            guard at >= (a.lastDelivery ?? at) else { return }
            a.lastDelivery = at
            a.lastDeliveryViaRelay = viaRelay
        }
    }

    func forgetActivity(desktopID: String) {
        var all = activities()
        guard all.removeValue(forKey: desktopID) != nil else { return }
        try? activityStore.save(all)
    }

    /// Read-modify-write; the app and the extension rarely write at once, and
    /// losing one timestamp then is harmless.
    private func updateActivity(_ id: String, _ change: (inout DesktopActivity) -> Void) {
        var all = activities()
        var a = all[id] ?? DesktopActivity()
        change(&a)
        all[id] = a
        try? activityStore.save(all)
    }
}
