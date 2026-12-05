import Foundation
import Synchronization
import Testing
import SiloProtocol
@testable import SiloCore

/// Minimal relay stub for the claim flow: answers per "METHOD url", records bodies.
final class RelayStub: URLProtocol {
    struct State: Sendable {
        var answers: [String: Int] = [:]
        var requests: [(key: String, body: Data)] = []
    }
    static let state = Mutex(State())
    static func reset(_ answers: [String: Int]) { state.withLock { $0 = State(answers: answers) } }
    static var keys: [String] { state.withLock { $0.requests.map(\.key) } }
    static func body(_ key: String) -> Data? { state.withLock { $0.requests.last { $0.key == key }?.body } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        var body = request.httpBody ?? Data()
        if body.isEmpty, let s = request.httpBodyStream {
            s.open(); defer { s.close() }
            var buf = [UInt8](repeating: 0, count: 4096)
            while s.hasBytesAvailable { let n = s.read(&buf, maxLength: buf.count); if n <= 0 { break }; body.append(buf, count: n) }
        }
        let key = "\(request.httpMethod ?? "GET") \(request.url!.absoluteString)"
        let status = Self.state.withLock { s -> Int? in s.requests.append((key, body)); return s.answers[key] }
        guard let status else { client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost)); return }
        let data = key.hasSuffix("/v1/info")
            ? Data(#"{"v":1,"mode":"public","push":"direct","apns_topics":["com.leros1337.silo"]}"#.utf8) : Data("{}".utf8)
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!,
                            cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@Suite("Token reclaim (§6.5 409 → claim → nonce → confirm)", .serialized)
struct ClaimFlowTests {
    let base = try! Fixture()
    let relay = "https://relay.example.dev"
    let inbox = ClaimNonceInbox()
    let events = EventLog()
    let nonce = "AAECAwQFBgcICQoLDA0ODw"

    func manager(timeout: Duration = .seconds(5)) -> RelayManager {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [RelayStub.self]
        let session = URLSession(configuration: cfg)
        let phone = base.phone
        let events = events
        return RelayManager(container: base.container, identity: phone, topic: "com.leros1337.silo", env: "development",
                            makeClient: { RelayClient(baseURL: $0, identity: phone, session: session) },
                            claimInbox: inbox, claimTimeout: timeout,
                            progress: { e in events.append(e) })
    }

    var desktop: DesktopRecord {
        DesktopRecord(id: base.desktop.deviceID, name: "mac", os: nil, kem: base.desktop.kemPublicKey,
                      sig: base.desktop.signingPublicKey, endpoints: [], relay: relay, pairedAt: Date())
    }

    func answers(confirm: Int = 200) -> [String: Int] {
        ["GET \(relay)/v1/info": 200, "POST \(relay)/v1/phones": 409,
         "POST \(relay)/v1/phones/claim": 202, "POST \(relay)/v1/phones/claim/confirm": confirm]
    }

    /// Delivers `nonce` as the background push would, once the claim request was sent.
    func deliverNonceAfterClaim(_ nonce: String) -> Task<Void, Never> {
        let inbox = inbox, relay = relay
        return Task {
            for _ in 0 ..< 200 {
                if RelayStub.keys.contains("POST \(relay)/v1/phones/claim") { inbox.deliver(nonce); return }
                try? await Task.sleep(for: .milliseconds(10))
            }
        }
    }

    @Test func reclaimSucceeds() async throws {
        RelayStub.reset(answers())
        let pusher = deliverNonceAfterClaim(nonce)
        let r = await manager().sync(desktops: [desktop], token: "tok")
        await pusher.value
        #expect(RelayStub.keys == ["GET \(relay)/v1/info", "POST \(relay)/v1/phones", "POST \(relay)/v1/phones/claim",
                                   "POST \(relay)/v1/phones/claim/confirm"])
        let claimBody = try #require(RelayStub.body("POST \(relay)/v1/phones/claim"))
        #expect(try JSONSerialization.jsonObject(with: claimBody) as! [String: String]
            == ["token": "tok", "env": "development", "topic": "com.leros1337.silo"], "same body as registration")
        let confirmBody = try #require(RelayStub.body("POST \(relay)/v1/phones/claim/confirm"))
        #expect(try JSONSerialization.jsonObject(with: confirmBody) as! [String: String] == ["nonce": nonce])
        #expect(r.updated.map(\.id) == [desktop.id] && r.updated[0].grant != nil)
        #expect(r.warnings.isEmpty)
        #expect(manager().record(for: relay)?.registeredToken == "tok")
        #expect(events.all == [.started(relay: relay), .succeeded(relay: relay)])
    }

    @Test func noPushGivesUpQuietlyAndRetriesAtMostThreeTimesPerHour() async {
        RelayStub.reset(answers())
        let m = manager(timeout: .milliseconds(200))
        let r = await m.sync(desktops: [desktop], token: "tok")
        #expect(r.updated.isEmpty && r.warnings[desktop.id] == .claimTimedOut)
        #expect(!RelayStub.keys.contains("POST \(relay)/v1/phones/claim/confirm"))
        #expect(events.all == [.started(relay: relay), .gaveUp(relay: relay)])
        _ = await m.sync(desktops: [desktop], token: "tok")
        _ = await m.sync(desktops: [desktop], token: "tok")
        let fourth = await m.sync(desktops: [desktop], token: "tok")
        #expect(RelayStub.keys.filter { $0 == "POST \(relay)/v1/phones/claim" }.count == 3, "relay allows 3 claims / hour")
        #expect(fourth.warnings[desktop.id] == .registrationFailed(.tokenInUse))
    }

    @Test func wrongNonceIsSurfaced() async {
        RelayStub.reset(answers(confirm: 403))
        let pusher = deliverNonceAfterClaim("d3Jvbmdfbm9uY2VfX19fXw")
        let r = await manager().sync(desktops: [desktop], token: "tok")
        await pusher.value
        #expect(r.updated.isEmpty && r.warnings[desktop.id] == .claimRejected)
        #expect(r.warnings[desktop.id]?.message.isEmpty == false)
        #expect(events.all.last == .failed(relay: relay, .claimRejected))
    }

    @Test func pairingDoesNotWaitForAClaim() async {
        RelayStub.reset(answers())
        let r = await manager(timeout: .seconds(30)).prepare(relay: URL(string: relay), desktopID: desktop.id, token: "tok")
        #expect(r.grant == nil && r.warning == .registrationFailed(.tokenInUse))
        #expect(!RelayStub.keys.contains("POST \(relay)/v1/phones/claim"), "claims run in the background sync, not in pairing")
    }

    @Test func staleNonceFromBeforeTheClaimIsIgnored() async {
        RelayStub.reset(answers())
        inbox.deliver("c3RhbGVfbm9uY2VfX19fXw") // arrives before the claim starts
        let r = await manager(timeout: .milliseconds(200)).sync(desktops: [desktop], token: "tok")
        #expect(r.warnings[desktop.id] == .claimTimedOut)
    }
}

final class EventLog: Sendable {
    private let m = Mutex<[ClaimProgress]>([])
    func append(_ e: ClaimProgress) { m.withLock { $0.append(e) } }
    var all: [ClaimProgress] { m.withLock { $0 } }
}

@Suite("Claim nonce inbox")
struct ClaimNonceInboxTests {
    @Test func parsesBackgroundPush() {
        let n = "AAECAwQFBgcICQoLDA0ODw"
        #expect(ClaimNonceInbox.nonce(from: ["aps": ["content-available": 1], "silo_claim": ["nonce": n]]) == n)
        #expect(ClaimNonceInbox.nonce(from: ["silo_claim": ["nonce": "short"]]) == nil, "16 bytes b64u only")
        #expect(ClaimNonceInbox.nonce(from: ["silo_claim": ["nonce": "AAECAwQFBgcICQoLDA0OD+"]]) == nil)
        #expect(ClaimNonceInbox.nonce(from: ["silo": [:]]) == nil)
    }

    @Test func waitReturnsDeliveredNonceOrTimesOut() async {
        let inbox = ClaimNonceInbox()
        inbox.reset()
        let t = Task { await inbox.wait(timeout: .seconds(2)) }
        inbox.deliver("AAECAwQFBgcICQoLDA0ODw")
        #expect(await t.value == "AAECAwQFBgcICQoLDA0ODw")
        inbox.reset()
        #expect(await inbox.wait(timeout: .milliseconds(100)) == nil)
    }
}
