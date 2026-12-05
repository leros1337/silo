import Foundation
import Synchronization
import Testing
@testable import SiloProtocol

/// Records requests and answers them from a per-URL table. Unknown URLs fail
/// with a connection error, like an unreachable Tailscale peer.
final class StubURLProtocol: URLProtocol {
    enum Answer: Sendable { case status(Int), body(Int, Data), full(Int, Data, [String: String]), connectionError, hang }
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

    @Test func endpointWithPathPrefix() async throws {
        StubURLProtocol.reset(["http://100.1.2.3:7465/silo/v1/inbox": .status(200)])
        let out = try await client.deliver(env, to: .init(endpoints: [URL(string: "http://100.1.2.3:7465/silo/")!], relay: nil, desktopID: "D"))
        #expect(out.status == 200)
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
