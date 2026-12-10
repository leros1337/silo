import Foundation

public struct DeliveryTarget: Hashable, Sendable {
    /// Desktop inbox base URLs, tried in order (`POST {endpoint}/v1/inbox`).
    public var endpoints: [URL]
    /// Relay base URL (`POST {relay}/v1/relay/{desktopID}`), tried last; nil = no relay.
    public var relay: URL?
    public var desktopID: String

    public init(endpoints: [URL], relay: URL?, desktopID: String) {
        self.endpoints = endpoints; self.relay = relay; self.desktopID = desktopID
    }
}

public struct DeliveryOutcome: Hashable, Sendable {
    public var url: URL
    public var status: Int
    /// Delivered to the relay (`202`), not to the desktop itself.
    public var viaRelay: Bool
    public init(url: URL, status: Int, viaRelay: Bool = false) { self.url = url; self.status = status; self.viaRelay = viaRelay }
}

public enum DeliveryError: Error, Equatable, Sendable {
    /// The desktop answered with a definitive 4xx (§6.1: 400/401/404/409/410).
    case rejected(status: Int)
    /// No route accepted the envelope.
    case unreachable
    /// Fetch path: the notice is unusable or the fetched envelope does not match it.
    case mismatch
}

/// Sends envelopes phone → desktop (PROTOCOL.md §6): each endpoint in order with
/// a 2 s timeout, then the relay.
///
/// Fallback rules: a transport error, timeout or 5xx moves on to the next route.
/// A 4xx from a desktop endpoint is final — the desktop is reachable and the
/// relay would deliver the same envelope to the same verdict.
public struct DeliveryClient: Sendable {
    public static let endpointTimeout: TimeInterval = 2
    public static let relayTimeout: TimeInterval = 10

    let session: URLSession

    public init(session: URLSession? = nil) {
        if let session {
            self.session = session
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.waitsForConnectivity = false
            cfg.httpCookieStorage = nil
            cfg.urlCache = nil
            self.session = URLSession(configuration: cfg)
        }
    }

    /// §5 step 6: the inbox holds a `pair_confirm` open until the user decides (≤ 125 s).
    public static let pairingTimeout: TimeInterval = 125

    public func deliver(_ envelope: Envelope, to target: DeliveryTarget) async throws(DeliveryError) -> DeliveryOutcome {
        try await deliver(envelope, to: target, endpointTimeout: Self.endpointTimeout)
    }

    /// `endpointTimeout`: 2 s normally; `pairingTimeout` for the long-polled `pair_confirm`.
    public func deliver(_ envelope: Envelope, to target: DeliveryTarget, endpointTimeout: TimeInterval) async throws(DeliveryError) -> DeliveryOutcome {
        let body: Data
        do { body = try JSONEncoder.silo.encode(envelope) } catch { throw .unreachable }

        for endpoint in target.endpoints {
            let url = Self.appending(["v1", "inbox"], to: endpoint)
            switch await post(body, to: url, timeout: endpointTimeout) {
            case let status? where (200 ..< 300).contains(status): return DeliveryOutcome(url: url, status: status)
            case let status? where (400 ..< 500).contains(status): throw .rejected(status: status)
            default: continue
            }
        }
        if let relay = target.relay {
            let url = Self.appending(["v1", "relay", target.desktopID], to: relay)
            switch await post(body, to: url, timeout: Self.relayTimeout) {
            case let status? where (200 ..< 300).contains(status): return DeliveryOutcome(url: url, status: status, viaRelay: true)
            case let status? where (400 ..< 500).contains(status): throw .rejected(status: status)
            default: break
            }
        }
        throw .unreachable
    }

    /// §5 `pair_confirm`: each endpoint is first probed with `GET /v1/health`
    /// (2 s) and must answer 200 with `id` == the desktop id from the QR; only
    /// then does it get the long-polled POST (≤ 125 s, held open until the user
    /// decides on the computer). Dead or mismatching endpoints are skipped at
    /// once, so the relay fallback starts within ~2 s per dead endpoint.
    public func deliverPairConfirm(_ envelope: Envelope, to target: DeliveryTarget) async throws(DeliveryError) -> DeliveryOutcome {
        for endpoint in target.endpoints where await isHealthy(endpoint, desktopID: target.desktopID) {
            // Deliver to this endpoint alone so a 5xx / transport error moves on to the next one.
            let single = DeliveryTarget(endpoints: [endpoint], relay: nil, desktopID: target.desktopID)
            do {
                return try await deliver(envelope, to: single, endpointTimeout: Self.pairingTimeout)
            } catch .rejected(let status) {
                throw .rejected(status: status)
            } catch {
                continue
            }
        }
        return try await deliver(envelope, to: DeliveryTarget(endpoints: [], relay: target.relay, desktopID: target.desktopID))
    }

    /// `GET {endpoint}/v1/health` → 200 `{"ok":true,"id":"<desktop id>"}`.
    func isHealthy(_ endpoint: URL, desktopID: String) async -> Bool {
        await health(of: endpoint, desktopID: desktopID) != nil
    }

    /// §6.1 `GET {endpoint}/v1/health` (2 s): the round trip when this desktop
    /// answers 200 with its own id, else nil (another desktop at that address,
    /// an error, or no answer).
    public func health(of endpoint: URL, desktopID: String) async -> Duration? {
        struct Health: Decodable { var id: String }
        let clock = ContinuousClock()
        let start = clock.now
        guard case let .some((status, body)) = await get(Self.appending(["v1", "health"], to: endpoint), timeout: Self.endpointTimeout),
              status == 200, let h = try? JSONDecoder().decode(Health.self, from: body), h.id == desktopID
        else { return nil }
        return clock.now - start
    }

    /// §6.3 fetch path: `GET {endpoint}/v1/outbox/{id}` for each endpoint (2 s
    /// timeout), then `GET {relay}/v1/relay/{desktopId}/stash/{id}`, with the same
    /// fallback rules as `deliver`. A 2xx whose body is not an envelope moves on.
    /// The fetched envelope must match the notice (`from`, `to`, `id`, sign_request).
    ///
    /// `target` comes from the paired-desktop record (relay URL) plus the
    /// filtered notice endpoints; the notice itself is unauthenticated.
    public func fetch(_ notice: FetchNotice, from target: DeliveryTarget) async throws(DeliveryError) -> Envelope {
        guard notice.v == 1, FetchNotice.isSafeID(notice.id), notice.from == target.desktopID else { throw .mismatch }
        var candidates: [(URL, TimeInterval)] = target.endpoints.map {
            (Self.appending(["v1", "outbox", notice.id], to: $0), Self.endpointTimeout)
        }
        if let relay = target.relay {
            candidates.append((Self.appending(["v1", "relay", target.desktopID, "stash", notice.id], to: relay), Self.relayTimeout))
        }
        for (url, timeout) in candidates {
            switch await get(url, timeout: timeout) {
            case let .some((status, body)) where (200 ..< 300).contains(status):
                guard let env = try? Envelope.decode(body) else { continue }
                guard env.from == notice.from, env.to == notice.to, env.id == notice.id, env.kind == .signRequest else {
                    throw .mismatch
                }
                return env
            case let .some((status, _)) where (400 ..< 500).contains(status):
                throw .rejected(status: status)
            default:
                continue
            }
        }
        throw .unreachable
    }

    private static let maxEnvelopeSize = 64 * 1024

    private func get(_ url: URL, timeout: TimeInterval) async -> (Int, Data)? {
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, resp) = try await session.data(for: req)
            guard let status = (resp as? HTTPURLResponse)?.statusCode else { return nil }
            return (status, data.count <= Self.maxEnvelopeSize ? data : Data())
        } catch {
            return nil
        }
    }

    /// Returns the HTTP status, or nil on a transport error.
    private func post(_ body: Data, to url: URL, timeout: TimeInterval) async -> Int? {
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        req.httpMethod = "POST"
        req.httpBody = body
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        do {
            let (_, resp) = try await session.data(for: req)
            return (resp as? HTTPURLResponse)?.statusCode
        } catch {
            return nil
        }
    }

    static func appending(_ components: [String], to base: URL) -> URL {
        components.reduce(base) { $0.appending(path: $1, directoryHint: .notDirectory) }
    }
}
