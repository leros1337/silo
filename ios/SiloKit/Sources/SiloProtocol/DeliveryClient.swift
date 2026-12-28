import Foundation

public struct DeliveryTarget: Hashable, Sendable {
    /// Desktop inbox base URLs, tried in order (`POST {endpoint}/v1/inbox`).
    public var endpoints: [URL]
    /// The desktop's relays, primary first (§6.8), tried after the endpoints, in
    /// order (`POST {relay}/v1/relay/{desktopID}`); empty = no relay. Always from
    /// the stored pairing / `relay_update`, never from a push or notice.
    public var relays: [URL]
    public var desktopID: String

    public init(endpoints: [URL], relays: [URL], desktopID: String) {
        self.endpoints = endpoints; self.relays = relays; self.desktopID = desktopID
    }

    /// A single relay (or none).
    public init(endpoints: [URL], relay: URL?, desktopID: String) {
        self.init(endpoints: endpoints, relays: relay.map { [$0] } ?? [], desktopID: desktopID)
    }

    /// The primary relay.
    public var relay: URL? { relays.first }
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
/// a 2 s timeout, then each relay in order (§6.8). The relays start early when no
/// endpoint has answered within `directHeadStart`.
///
/// Fallback rules (§6.2, §6.8): a transport error, timeout or 5xx moves on to the
/// next route. A 4xx is final — the desktop (or the relay in front of it) has
/// given its verdict, and another route would deliver the same envelope to the
/// same one — except a `429` from a relay that isn't the last: that relay is
/// throttling, and the next one may succeed. While both routes are under way, see
/// `race`.
public struct DeliveryClient: Sendable {
    public static let endpointTimeout: TimeInterval = 2
    public static let relayTimeout: TimeInterval = 10

    /// Off: endpoints are skipped wherever a relay can be used instead. Pairing
    /// ignores it: without a push grant, only a direct answer can confirm it.
    public var usesEndpoints: Bool
    let directHeadStart: Duration
    let session: URLSession

    public init(session: URLSession? = nil, usesEndpoints: Bool = true, directHeadStart: Duration = .milliseconds(300)) {
        self.usesEndpoints = usesEndpoints
        self.directHeadStart = directHeadStart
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
        let body = try Self.encode(envelope)
        let endpoints = endpoints(of: target)
        if endpoints.isEmpty { return try await sendToRelays(body, target) }
        if target.relays.isEmpty { return try await sendToEndpoints(body, endpoints, timeout: Self.endpointTimeout) }
        return try await race(body, endpoints: endpoints, target: target).get()
    }

    private func endpoints(of target: DeliveryTarget) -> [URL] {
        usesEndpoints || target.relays.isEmpty ? target.endpoints : []
    }

    private static func encode(_ envelope: Envelope) throws(DeliveryError) -> Data {
        do { return try JSONEncoder.silo.encode(envelope) } catch { throw .unreachable }
    }

    private enum RaceEvent: Sendable {
        case direct(Result<DeliveryOutcome, DeliveryError>)
        case relay(Result<DeliveryOutcome, DeliveryError>)
        case headStartOver
    }

    /// §6.2: endpoints first; the relays join after `directHeadStart`, or at once
    /// when the endpoints fail sooner. The first success wins. The desktop may get
    /// the envelope twice and then answers the later copy with 409, so that is not
    /// final while the relays are under way. Its other 4xx are, 404 included: it
    /// checks for a repeat first, so 404 means that it no longer waits.
    private func race(_ body: Data, endpoints: [URL], target: DeliveryTarget) async -> Result<DeliveryOutcome, DeliveryError> {
        await withTaskGroup(of: RaceEvent.self) { group in
            defer { group.cancelAll() }
            group.addTask {
                .direct(await Self.result { () throws(DeliveryError) in
                    try await sendToEndpoints(body, endpoints, timeout: Self.endpointTimeout)
                })
            }
            group.addTask {
                try? await Task.sleep(for: directHeadStart)
                return .headStartOver
            }
            var relaysStarted = false
            var directError: DeliveryError?
            var relayError: DeliveryError?
            for await event in group {
                switch event {
                case .direct(.success(let outcome)), .relay(.success(let outcome)):
                    return .success(outcome)
                case .direct(.failure(let error)):
                    if case .rejected(let status) = error, !relaysStarted || status != 409 {
                        return .failure(error)
                    }
                    directError = error
                case .relay(.failure(let error)):
                    relayError = error
                case .headStartOver:
                    break
                }
                if let directError, let relayError {
                    if case .rejected = directError { return .failure(directError) }
                    return .failure(relayError)
                }
                if !relaysStarted, !Task.isCancelled {
                    relaysStarted = true
                    group.addTask {
                        .relay(await Self.result { () throws(DeliveryError) in try await sendToRelays(body, target) })
                    }
                }
            }
            return .failure(directError ?? .unreachable)
        }
    }

    private static func result(_ send: () async throws(DeliveryError) -> DeliveryOutcome) async -> Result<DeliveryOutcome, DeliveryError> {
        do { return .success(try await send()) } catch { return .failure(error) }
    }

    private func sendToEndpoints(_ body: Data, _ endpoints: [URL], timeout: TimeInterval) async throws(DeliveryError) -> DeliveryOutcome {
        for endpoint in endpoints {
            let url = Self.appending(["v1", "inbox"], to: endpoint)
            switch await post(body, to: url, timeout: timeout) {
            case let status? where (200 ..< 300).contains(status): return DeliveryOutcome(url: url, status: status)
            case let status? where (400 ..< 500).contains(status): throw .rejected(status: status)
            default: continue
            }
        }
        throw .unreachable
    }

    private func sendToRelays(_ body: Data, _ target: DeliveryTarget) async throws(DeliveryError) -> DeliveryOutcome {
        for (i, relay) in target.relays.enumerated() {
            let url = Self.appending(["v1", "relay", target.desktopID], to: relay)
            switch await post(body, to: url, timeout: Self.relayTimeout) {
            case let status? where (200 ..< 300).contains(status): return DeliveryOutcome(url: url, status: status, viaRelay: true)
            case 429? where i < target.relays.count - 1: continue // §6.8: that relay throttles; the next may not
            case let status? where (400 ..< 500).contains(status): throw .rejected(status: status)
            default: continue // unreachable, or 503: the desktop isn't connected there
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
        let body = try Self.encode(envelope)
        for endpoint in target.endpoints where await isHealthy(endpoint, desktopID: target.desktopID) {
            // Deliver to this endpoint alone so a 5xx / transport error moves on to the next one.
            do {
                return try await sendToEndpoints(body, [endpoint], timeout: Self.pairingTimeout)
            } catch .rejected(let status) {
                throw .rejected(status: status)
            } catch {
                continue
            }
        }
        return try await sendToRelays(body, target)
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
    /// timeout), then `GET {relay}/v1/relay/{desktopId}/stash/{id}` at each relay
    /// in order (§6.8), with the same fallback rules as `deliver`. A 2xx whose body
    /// is not an envelope moves on. Between relays (§6.8), a stash `429` (that relay
    /// throttles) or `404` (the desktop stashes at the relay it pushes through, and
    /// the notice doesn't say which) moves on to the next relay; from the last
    /// relay they are final. Endpoints keep the §6.2 rules.
    /// The fetched envelope must match the notice (`from`, `to`, `id`, sign_request).
    ///
    /// `target` comes from the paired-desktop record (relay URLs) plus the
    /// filtered notice endpoints; the notice itself is unauthenticated.
    ///
    /// The whole fetch stays within `budget` (the notification extension has about
    /// 30 s): each request gets at most what is left, and none starts with less
    /// than `minimumAttempt` left.
    public func fetch(_ notice: FetchNotice, from target: DeliveryTarget,
                      budget: Duration = fetchBudget) async throws(DeliveryError) -> Envelope {
        guard notice.v == 1, FetchNotice.isSafeID(notice.id), notice.from == target.desktopID else { throw .mismatch }
        var candidates: [(url: URL, timeout: TimeInterval, stash: Bool)] = endpoints(of: target).map {
            (Self.appending(["v1", "outbox", notice.id], to: $0), Self.endpointTimeout, false)
        }
        for relay in target.relays {
            candidates.append((Self.appending(["v1", "relay", target.desktopID, "stash", notice.id], to: relay), Self.relayTimeout, true))
        }
        let deadline = ContinuousClock.now + budget
        for (i, c) in candidates.enumerated() {
            let left = ContinuousClock.now.duration(to: deadline)
            guard left >= Self.minimumAttempt else { break }
            switch await get(c.url, timeout: min(c.timeout, Self.seconds(left))) {
            case let .some((status, body)) where (200 ..< 300).contains(status):
                guard let env = try? Envelope.decode(body) else { continue }
                guard env.from == notice.from, env.to == notice.to, env.id == notice.id, env.kind == .signRequest else {
                    throw .mismatch
                }
                return env
            case let .some((status, _)) where c.stash && (status == 404 || status == 429) && i < candidates.count - 1:
                continue
            case let .some((status, _)) where (400 ..< 500).contains(status):
                throw .rejected(status: status)
            default:
                continue
            }
        }
        throw .unreachable
    }

    /// Overall time for one §6.3 fetch, leaving the extension time to verify and
    /// show the request.
    public static let fetchBudget: Duration = .seconds(20)
    /// A request isn't started with less time than this left.
    static let minimumAttempt: Duration = .milliseconds(250)

    private static func seconds(_ d: Duration) -> TimeInterval {
        Double(d.components.seconds) + Double(d.components.attoseconds) / 1e18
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
