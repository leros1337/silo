import Foundation
import Synchronization
import Testing
@testable import SiloProtocol

/// Records requests and answers them from a per-URL table. Unknown URLs fail
/// with a connection error, like an unreachable Tailscale peer.
final class StubURLProtocol: URLProtocol {
    enum Answer: Sendable { case status(Int), body(Int, Data), full(Int, Data, [String: String]), connectionError, hang, delayed(Double, Int) }
    struct State: Sendable {
        var answers: [String: Answer] = [:]
        var seen: [(url: String, timeout: TimeInterval, body: Data?)] = []
        var methods: [String] = []
        var headers: [[String: String]] = []
    }
    static let state = Mutex(State())

    static func reset(_ answers: [String: Answer]) { state.withLock { $0 = State(answers: answers) } }
    static var seenURLs: [String] { state.withLock { $0.seen.map(\.url) } }
    static var seenTimeouts: [TimeInterval] { state.withLock { $0.seen.map(\.timeout) } }
    static var lastBody: Data? { state.withLock { $0.seen.last?.body } }
    static var methods: [String] { state.withLock { $0.methods } }
    static var lastHeaders: [String: String] { state.withLock { $0.headers.last ?? [:] } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let url = request.url!.absoluteString
        var body = request.httpBody
        if body == nil, let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var d = Data(); var buf = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable { let n = stream.read(&buf, maxLength: buf.count); if n <= 0 { break }; d.append(buf, count: n) }
            body = d
        }
        let answer = Self.state.withLock { s -> Answer in
            s.seen.append((url, request.timeoutInterval, body))
            let method = request.httpMethod ?? "GET"
            s.methods.append(method)
            s.headers.append(request.allHTTPHeaderFields ?? [:])
            // "METHOD url" entries win over plain "url" entries.
            return s.answers["\(method) \(url)"] ?? s.answers[url] ?? .connectionError
        }
        switch answer {
        case .connectionError:
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
        case .hang:
            // Never answers, like a dead Tailscale peer whose SYNs go nowhere.
            let timeout = request.timeoutInterval
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [weak self] in
                guard let self else { return }
                self.client?.urlProtocol(self, didFailWithError: URLError(.timedOut))
            }
        case let .delayed(seconds, code):
            DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { [weak self] in
                self?.respond(code, Data("{}".utf8))
            }
        case let .status(code):
            respond(code, Data("{}".utf8))
        case let .body(code, data):
            respond(code, data)
        case let .full(code, data, headers):
            respond(code, data, headers)
        }
    }

    private func respond(_ code: Int, _ data: Data, _ headers: [String: String]? = nil) {
        let resp = HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

/// Both suites share the global URLProtocol stub, so they run serially as one group.
@Suite(.serialized) struct StubbedNetworkTests {}

extension StubbedNetworkTests {
@Suite("Delivery fallback (§6)")
struct DeliveryTests {
    let client: DeliveryClient = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubURLProtocol.self]
        return DeliveryClient(session: URLSession(configuration: cfg))
    }()
    let env: Envelope = {
        let a = SoftwareTransportIdentity.generate(), b = SoftwareTransportIdentity.generate()
        return try! EnvelopeCrypto.seal(Data("{}".utf8), kind: .signResponse, id: "r", from: a, to: b.peer, now: 1)
    }()
    let e1 = URL(string: "http://100.101.102.103:7465")!
    let e2 = URL(string: "http://mac.tail1234.ts.net:7465")!
    let relay = URL(string: "https://relay.example.dev")!

    @Test func firstReachableEndpointWins() async throws {
        StubURLProtocol.reset(["http://mac.tail1234.ts.net:7465/v1/inbox": .status(202)])
        let out = try await client.deliver(env, to: .init(endpoints: [e1, e2], relay: relay, desktopID: "D"))
        #expect(out == .init(url: URL(string: "http://mac.tail1234.ts.net:7465/v1/inbox")!, status: 202))
        #expect(StubURLProtocol.seenURLs == ["http://100.101.102.103:7465/v1/inbox", "http://mac.tail1234.ts.net:7465/v1/inbox"])
        #expect(StubURLProtocol.seenTimeouts.allSatisfy { $0 == 2 })
        let body = try #require(StubURLProtocol.lastBody)
        #expect(try JSONDecoder().decode(Envelope.self, from: body) == env)
    }

    @Test func fallsBackToRelayInOrder() async throws {
        StubURLProtocol.reset([
            "http://mac.tail1234.ts.net:7465/v1/inbox": .status(503),
            "https://relay.example.dev/v1/relay/D": .status(202),
        ])
        let out = try await client.deliver(env, to: .init(endpoints: [e1, e2], relay: relay, desktopID: "D"))
        #expect(out.url.absoluteString == "https://relay.example.dev/v1/relay/D")
        #expect(StubURLProtocol.seenURLs == [
            "http://100.101.102.103:7465/v1/inbox",
            "http://mac.tail1234.ts.net:7465/v1/inbox",
            "https://relay.example.dev/v1/relay/D",
        ])
    }

    @Test func noRelayMeansFailure() async throws {
        StubURLProtocol.reset([:])
        await #expect(throws: DeliveryError.self) {
            try await client.deliver(env, to: .init(endpoints: [e1], relay: nil, desktopID: "D"))
        }
        #expect(StubURLProtocol.seenURLs == ["http://100.101.102.103:7465/v1/inbox"])
    }

    @Test func relayNotConnected() async throws {
        StubURLProtocol.reset(["https://relay.example.dev/v1/relay/D": .status(503)])
        await #expect(throws: DeliveryError.self) {
            try await client.deliver(env, to: .init(endpoints: [], relay: relay, desktopID: "D"))
        }
    }

    @Test func clientErrorFromDesktopStopsFallback() async throws {
        StubURLProtocol.reset(["http://100.101.102.103:7465/v1/inbox": .status(410)])
        await #expect(throws: DeliveryError.rejected(status: 410)) {
            try await client.deliver(env, to: .init(endpoints: [e1, e2], relay: relay, desktopID: "D"))
        }
        #expect(StubURLProtocol.seenURLs == ["http://100.101.102.103:7465/v1/inbox"])
    }

    // §6.8: replies try the endpoints, then each relay in order.
    @Test func fallsBackToTheBackupRelay() async throws {
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/D": .status(503), // desktop not connected there
            "https://backup.example.net/v1/relay/D": .status(202),
        ])
        let out = try await client.deliver(env, to: .init(endpoints: [e1], relays: [relay, backup], desktopID: "D"))
        #expect(out == .init(url: URL(string: "https://backup.example.net/v1/relay/D")!, status: 202, viaRelay: true))
        #expect(StubURLProtocol.seenURLs == [
            "http://100.101.102.103:7465/v1/inbox",
            "https://relay.example.dev/v1/relay/D",
            "https://backup.example.net/v1/relay/D",
        ])
        #expect(StubURLProtocol.seenTimeouts == [2, 10, 10])
    }

    @Test func unreachablePrimaryRelayFallsBackToTheBackup() async throws {
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset(["https://backup.example.net/v1/relay/D": .status(202)])
        let out = try await client.deliver(env, to: .init(endpoints: [], relays: [relay, backup], desktopID: "D"))
        #expect(out.url.host == "backup.example.net" && out.viaRelay)
    }

    // §6.8: a throttling relay (429) is not final while another relay follows.
    @Test func throttledPrimaryRelayFallsBackToTheBackup() async throws {
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/D": .status(429),
            "https://backup.example.net/v1/relay/D": .status(202),
        ])
        let out = try await client.deliver(env, to: .init(endpoints: [], relays: [relay, backup], desktopID: "D"))
        #expect(out == .init(url: URL(string: "https://backup.example.net/v1/relay/D")!, status: 202, viaRelay: true))
        #expect(StubURLProtocol.seenURLs == ["https://relay.example.dev/v1/relay/D", "https://backup.example.net/v1/relay/D"])
    }

    @Test func throttlingAtTheLastRelayOrAnEndpointIsFinal() async throws {
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/D": .status(429),
            "https://backup.example.net/v1/relay/D": .status(429),
        ])
        await #expect(throws: DeliveryError.rejected(status: 429)) {
            try await client.deliver(env, to: .init(endpoints: [], relays: [relay, backup], desktopID: "D"))
        }
        // Endpoints keep §6.2: a 429 from the desktop stops.
        StubURLProtocol.reset([
            "http://100.101.102.103:7465/v1/inbox": .status(429),
            "https://relay.example.dev/v1/relay/D": .status(202),
        ])
        await #expect(throws: DeliveryError.rejected(status: 429)) {
            try await client.deliver(env, to: .init(endpoints: [e1], relays: [relay], desktopID: "D"))
        }
        #expect(StubURLProtocol.seenURLs == ["http://100.101.102.103:7465/v1/inbox"])
    }

    @Test func pairConfirmSkipsAThrottledRelay() async throws {
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/D": .status(429),
            "https://backup.example.net/v1/relay/D": .status(202),
        ])
        let out = try await client.deliverPairConfirm(env, to: .init(endpoints: [], relays: [relay, backup], desktopID: "D"))
        #expect(out.url.host == "backup.example.net")
    }

    @Test func clientErrorFromARelayIsFinal() async throws {
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/D": .status(400),
            "https://backup.example.net/v1/relay/D": .status(202),
        ])
        await #expect(throws: DeliveryError.rejected(status: 400)) {
            try await client.deliver(env, to: .init(endpoints: [], relays: [relay, backup], desktopID: "D"))
        }
        #expect(StubURLProtocol.seenURLs == ["https://relay.example.dev/v1/relay/D"])
    }

    @Test func everyRelayDownIsUnreachable() async throws {
        StubURLProtocol.reset([:])
        let backup = URL(string: "https://backup.example.net")!
        await #expect(throws: DeliveryError.unreachable) {
            try await client.deliver(env, to: .init(endpoints: [], relays: [relay, backup], desktopID: "D"))
        }
        #expect(StubURLProtocol.seenURLs.count == 2)
    }

    @Test func pairConfirmFallsBackThroughEveryRelay() async throws {
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset(["https://backup.example.net/v1/relay/D": .status(202)])
        let out = try await client.deliverPairConfirm(env, to: .init(endpoints: [], relays: [relay, backup], desktopID: "D"))
        #expect(out.viaRelay && out.url.host == "backup.example.net")
    }

    @Test func endpointWithPathPrefix() async throws {
        StubURLProtocol.reset(["http://100.1.2.3:7465/silo/v1/inbox": .status(200)])
        let out = try await client.deliver(env, to: .init(endpoints: [URL(string: "http://100.1.2.3:7465/silo/")!], relay: nil, desktopID: "D"))
        #expect(out.status == 200)
    }
}

}

extension StubbedNetworkTests {
@Suite("Endpoints and relays at once (§6.2)")
struct DeliveryRaceTests {
    let env: Envelope = {
        let a = SoftwareTransportIdentity.generate(), b = SoftwareTransportIdentity.generate()
        return try! EnvelopeCrypto.seal(Data("{}".utf8), kind: .signResponse, id: "r", from: a, to: b.peer, now: 1)
    }()
    let both = DeliveryTarget(endpoints: [URL(string: "http://100.101.102.103:7465")!],
                              relay: URL(string: "https://relay.example.dev")!, desktopID: "D")
    let inbox = "http://100.101.102.103:7465/v1/inbox"
    let relay = "https://relay.example.dev/v1/relay/D"

    func client(headStart: Duration = .milliseconds(50), usesEndpoints: Bool = true) -> DeliveryClient {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubURLProtocol.self]
        return DeliveryClient(session: URLSession(configuration: cfg), usesEndpoints: usesEndpoints, directHeadStart: headStart)
    }

    @Test func aSilentEndpointDoesNotHoldUpTheRelay() async throws {
        StubURLProtocol.reset([inbox: .hang, relay: .status(202)])
        let start = ContinuousClock.now
        let out = try await client(headStart: .milliseconds(300)).deliver(env, to: both)
        let elapsed = ContinuousClock.now - start
        #expect(out.viaRelay)
        #expect(elapsed >= .milliseconds(290) && elapsed < .milliseconds(1500), "took \(elapsed)")
    }

    @Test func anEndpointAnsweringInTimeKeepsTheRelayOut() async throws {
        StubURLProtocol.reset([inbox: .delayed(0.05, 202), relay: .status(202)])
        let out = try await client(headStart: .seconds(1)).deliver(env, to: both)
        #expect(!out.viaRelay)
        #expect(StubURLProtocol.seenURLs == [inbox])
    }

    @Test func aSlowEndpointStillWinsOverASlowerRelay() async throws {
        StubURLProtocol.reset([inbox: .delayed(0.3, 202), relay: .hang])
        #expect(try await client().deliver(env, to: both).viaRelay == false)
        #expect(StubURLProtocol.seenURLs == [inbox, relay])
    }

    @Test func aDuplicateAnswerWaitsForTheRelay() async throws {
        StubURLProtocol.reset([inbox: .delayed(0.2, 409), relay: .delayed(0.5, 202)])
        #expect(try await client().deliver(env, to: both).viaRelay)
    }

    @Test func aDuplicateAnswerIsFinalWhenTheRelayFails() async {
        StubURLProtocol.reset([inbox: .delayed(0.2, 409), relay: .delayed(0.4, 503)])
        await #expect(throws: DeliveryError.rejected(status: 409)) { try await client().deliver(env, to: both) }
    }

    /// 404: the desktop no longer waits. A second copy never gets it (that is 409),
    /// so the relay's 202, which only means "passed on", must not hide it.
    @Test(arguments: [404, 410]) func anotherRejectionByTheDesktopIsFinalAtOnce(status: Int) async {
        StubURLProtocol.reset([inbox: .delayed(0.2, status), relay: .delayed(0.5, 202)])
        await #expect(throws: DeliveryError.rejected(status: status)) { try await client().deliver(env, to: both) }
    }

    @Test func aRelayRejectionWaitsForTheEndpoint() async throws {
        StubURLProtocol.reset([inbox: .delayed(0.4, 202), relay: .status(400)])
        #expect(try await client().deliver(env, to: both).viaRelay == false)
        StubURLProtocol.reset([inbox: .delayed(0.4, 503), relay: .status(400)])
        await #expect(throws: DeliveryError.rejected(status: 400)) { try await client().deliver(env, to: both) }
    }

    @Test func endpointsOffUsesTheRelayOnly() async throws {
        StubURLProtocol.reset([inbox: .status(202), relay: .status(202)])
        #expect(try await client(usesEndpoints: false).deliver(env, to: both).viaRelay)
        #expect(StubURLProtocol.seenURLs == [relay])
    }

    @Test func endpointsOffStillServesADesktopWithoutARelay() async throws {
        StubURLProtocol.reset([inbox: .status(202)])
        let target = DeliveryTarget(endpoints: both.endpoints, relays: [], desktopID: "D")
        #expect(try await client(usesEndpoints: false).deliver(env, to: target).viaRelay == false)
    }

    @Test func endpointsOffDoesNotAffectPairing() async throws {
        StubURLProtocol.reset(["http://100.101.102.103:7465/v1/health": .body(200, Data(#"{"ok":true,"id":"D"}"#.utf8)),
                               inbox: .status(200), relay: .status(202)])
        let out = try await client(usesEndpoints: false).deliverPairConfirm(env, to: both)
        #expect(out.status == 200 && !out.viaRelay)
    }

    @Test func endpointsOffFetchesFromTheStashOnly() async throws {
        let desktop = SoftwareTransportIdentity.generate(), phone = SoftwareTransportIdentity.generate()
        let id = "AAECAwQFBgcICQoLDA0ODw"
        let request = try EnvelopeCrypto.seal(Data("{}".utf8), kind: .signRequest, id: id, from: desktop, to: phone.peer, now: 1)
        let stash = "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)"
        StubURLProtocol.reset([stash: .body(200, try JSONEncoder().encode(request))])
        let notice = FetchNotice(v: 1, from: desktop.deviceID, to: phone.deviceID, id: id, endpoints: [], relay: true)
        let target = DeliveryTarget(endpoints: both.endpoints, relays: both.relays, desktopID: desktop.deviceID)
        #expect(try await client(usesEndpoints: false).fetch(notice, from: target) == request)
        #expect(StubURLProtocol.seenURLs == [stash])
    }

    /// A notice with `relay: false` (the stash failed) gives a target without relays:
    /// the desktop is then the only source, whatever the setting.
    @Test func endpointsOffStillFetchesWhatTheRelayDoesNotHave() async throws {
        let desktop = SoftwareTransportIdentity.generate(), phone = SoftwareTransportIdentity.generate()
        let id = "AAECAwQFBgcICQoLDA0ODw"
        let request = try EnvelopeCrypto.seal(Data("{}".utf8), kind: .signRequest, id: id, from: desktop, to: phone.peer, now: 1)
        let outbox = "http://100.101.102.103:7465/v1/outbox/\(id)"
        StubURLProtocol.reset([outbox: .body(200, try JSONEncoder().encode(request))])
        let notice = FetchNotice(v: 1, from: desktop.deviceID, to: phone.deviceID, id: id,
                                 endpoints: both.endpoints.map(\.absoluteString), relay: false)
        let target = DeliveryTarget(endpoints: both.endpoints, relays: [], desktopID: desktop.deviceID)
        #expect(try await client(usesEndpoints: false).fetch(notice, from: target) == request)
        #expect(StubURLProtocol.seenURLs == [outbox])
    }
}
}

extension StubbedNetworkTests {
@Suite("Fetch path (§6.3)")
struct FetchTests {
    let client: DeliveryClient = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubURLProtocol.self]
        return DeliveryClient(session: URLSession(configuration: cfg))
    }()
    let desktop = SoftwareTransportIdentity.generate()
    let phone = SoftwareTransportIdentity.generate()
    let e1 = URL(string: "http://100.101.102.103:7465")!
    let relay = URL(string: "https://relay.example.dev")!
    let id = "AAECAwQFBgcICQoLDA0ODw"

    func envelope(id: String? = nil, from: SoftwareTransportIdentity? = nil) throws -> Envelope {
        try EnvelopeCrypto.seal(Data("{}".utf8), kind: .signRequest, id: id ?? self.id, from: from ?? desktop, to: phone.peer, now: 1)
    }
    var notice: FetchNotice { FetchNotice(v: 1, from: desktop.deviceID, to: phone.deviceID, id: id, endpoints: [e1.absoluteString], relay: true) }
    var target: DeliveryTarget { DeliveryTarget(endpoints: [e1], relay: relay, desktopID: desktop.deviceID) }

    @Test func noticeJSON() throws {
        let json = #"{"v":1,"from":"F","to":"T","id":"I","endpoints":["http://100.1.1.1:7465"],"relay":true}"#
        let n = try JSONDecoder().decode(FetchNotice.self, from: Data(json.utf8))
        #expect(n == FetchNotice(v: 1, from: "F", to: "T", id: "I", endpoints: ["http://100.1.1.1:7465"], relay: true))
        let minimal = try JSONDecoder().decode(FetchNotice.self, from: Data(#"{"v":1,"from":"F","to":"T","id":"I"}"#.utf8))
        #expect(minimal.endpoints == nil && minimal.relay == nil)
    }

    @Test func outboxFirst() async throws {
        let env = try envelope()
        StubURLProtocol.reset(["http://100.101.102.103:7465/v1/outbox/\(id)": .body(200, try JSONEncoder.silo.encode(env))])
        let got = try await client.fetch(notice, from: target)
        #expect(got == env)
        #expect(StubURLProtocol.methods == ["GET"])
        #expect(StubURLProtocol.seenTimeouts == [2])
    }

    @Test func fallsBackToRelayStash() async throws {
        let env = try envelope()
        StubURLProtocol.reset([
            "http://100.101.102.103:7465/v1/outbox/\(id)": .status(503),
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)": .body(200, try JSONEncoder.silo.encode(env)),
        ])
        #expect(try await client.fetch(notice, from: target) == env)
        #expect(StubURLProtocol.seenURLs.count == 2)
    }

    // §6.8: the stash at each relay in order (the notice doesn't say which relay holds it).
    @Test func fetchesFromTheSecondRelaysStash() async throws {
        let env = try envelope()
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "http://100.101.102.103:7465/v1/outbox/\(id)": .status(503),
            "https://backup.example.net/v1/relay/\(desktop.deviceID)/stash/\(id)": .body(200, try JSONEncoder.silo.encode(env)),
        ])
        let t = DeliveryTarget(endpoints: [e1], relays: [relay, backup], desktopID: desktop.deviceID)
        #expect(try await client.fetch(notice, from: t) == env)
        #expect(StubURLProtocol.seenURLs == [
            "http://100.101.102.103:7465/v1/outbox/\(id)",
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)",
            "https://backup.example.net/v1/relay/\(desktop.deviceID)/stash/\(id)",
        ])
    }

    /// A stash that isn't at one relay (404) may be at the next one: the desktop
    /// stashes at the relay it pushes through.
    @Test func missingStashMovesOnToTheNextRelay() async throws {
        let env = try envelope()
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)": .status(404),
            "https://backup.example.net/v1/relay/\(desktop.deviceID)/stash/\(id)": .body(200, try JSONEncoder.silo.encode(env)),
        ])
        let t = DeliveryTarget(endpoints: [], relays: [relay, backup], desktopID: desktop.deviceID)
        #expect(try await client.fetch(notice, from: t) == env)
        // Not found anywhere: the last answer stands.
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)": .status(404),
            "https://backup.example.net/v1/relay/\(desktop.deviceID)/stash/\(id)": .status(404),
        ])
        await #expect(throws: DeliveryError.rejected(status: 404)) { try await client.fetch(notice, from: t) }
    }

    /// The NSE has ~30 s: the whole fetch stays within its budget, the last relay
    /// gets only what is left.
    @Test func fetchStaysWithinItsTimeBudget() async throws {
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)": .hang,
            "https://backup.example.net/v1/relay/\(desktop.deviceID)/stash/\(id)": .hang,
        ])
        let t = DeliveryTarget(endpoints: [], relays: [relay, backup], desktopID: desktop.deviceID)
        let start = ContinuousClock.now
        await #expect(throws: DeliveryError.unreachable) { try await client.fetch(notice, from: t, budget: .milliseconds(1500)) }
        #expect(ContinuousClock.now - start < .seconds(3))
        #expect(StubURLProtocol.seenTimeouts.allSatisfy { $0 <= 1.5 })
        #expect(DeliveryClient.fetchBudget <= .seconds(20))
    }

    @Test func throttledStashMovesOnToTheNextRelay() async throws {
        let env = try envelope()
        let backup = URL(string: "https://backup.example.net")!
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)": .status(429),
            "https://backup.example.net/v1/relay/\(desktop.deviceID)/stash/\(id)": .body(200, try JSONEncoder.silo.encode(env)),
        ])
        let t = DeliveryTarget(endpoints: [], relays: [relay, backup], desktopID: desktop.deviceID)
        #expect(try await client.fetch(notice, from: t) == env)
        // From the last relay it is final; other 4xx between relays stay final.
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)": .status(404),
            "https://backup.example.net/v1/relay/\(desktop.deviceID)/stash/\(id)": .status(429),
        ])
        await #expect(throws: DeliveryError.rejected(status: 429)) { try await client.fetch(notice, from: t) }
        StubURLProtocol.reset([
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)": .status(403),
            "https://backup.example.net/v1/relay/\(desktop.deviceID)/stash/\(id)": .body(200, try JSONEncoder.silo.encode(env)),
        ])
        await #expect(throws: DeliveryError.rejected(status: 403)) { try await client.fetch(notice, from: t) }
        #expect(StubURLProtocol.seenURLs.count == 1)
    }

    @Test func fourXXIsFinal() async throws {
        StubURLProtocol.reset(["http://100.101.102.103:7465/v1/outbox/\(id)": .status(404)])
        await #expect(throws: DeliveryError.rejected(status: 404)) { try await client.fetch(notice, from: target) }
        #expect(StubURLProtocol.seenURLs.count == 1)
    }

    @Test func garbageBodyMovesOn() async throws {
        let env = try envelope()
        StubURLProtocol.reset([
            "http://100.101.102.103:7465/v1/outbox/\(id)": .body(200, Data("nope".utf8)),
            "https://relay.example.dev/v1/relay/\(desktop.deviceID)/stash/\(id)": .body(200, try JSONEncoder.silo.encode(env)),
        ])
        #expect(try await client.fetch(notice, from: target) == env)
    }

    @Test func mismatchedEnvelopeRejected() async throws {
        let other = try envelope(id: "EBESExQVFhcYGRobHB0eHw")
        StubURLProtocol.reset(["http://100.101.102.103:7465/v1/outbox/\(id)": .body(200, try JSONEncoder.silo.encode(other))])
        await #expect(throws: DeliveryError.mismatch) { try await client.fetch(notice, from: target) }
        let stranger = try envelope(from: SoftwareTransportIdentity.generate())
        StubURLProtocol.reset(["http://100.101.102.103:7465/v1/outbox/\(id)": .body(200, try JSONEncoder.silo.encode(stranger))])
        await #expect(throws: DeliveryError.mismatch) { try await client.fetch(notice, from: target) }
    }

    @Test func rejectsUnsafeIDs() async {
        var n = notice
        n.id = "../../v1/push"
        StubURLProtocol.reset([:])
        await #expect(throws: DeliveryError.mismatch) { try await client.fetch(n, from: target) }
        #expect(StubURLProtocol.seenURLs.isEmpty)
    }
}
}
