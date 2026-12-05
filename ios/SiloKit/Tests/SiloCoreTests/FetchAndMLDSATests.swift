import CryptoKit
import Foundation
import Synchronization
import Testing
import SiloKeys
import SiloProtocol
import SiloSSH
@testable import SiloCore

@Suite("Fetch notices (§6.3) in the NSE/app path")
struct FetchNoticeProcessingTests {
    func notice(_ f: Fixture, id: String = "AAECAwQFBgcICQoLDA0ODw", to: String? = nil,
                endpoints: [String]? = ["http://100.101.102.103:7465"], relay: Bool? = true) -> FetchNotice {
        FetchNotice(v: 1, from: f.desktop.deviceID, to: to ?? f.phone.deviceID, id: id, endpoints: endpoints, relay: relay)
    }

    @Test func parsesSiloFetchPayload() throws {
        let f = try Fixture()
        let n = notice(f)
        let info: [AnyHashable: Any] = ["aps": [:], "silo_fetch": try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(n))]
        #expect(IncomingRequestProcessor.fetchNotice(from: info) == n)
        #expect(IncomingRequestProcessor.fetchNotice(from: ["silo": [:]]) == nil)
    }

    @Test func fetchesThenProcessesLikeInline() async throws {
        let f = try Fixture()
        let req = SignRequest(key: Data([1]), data: Data(repeating: 0x42, count: 7000), expires: f.now + 60)
        let env = try f.requestEnvelope(req)
        let seen = Mutex<[DeliveryTarget]>([])
        let p = try await f.processor.process(notice: notice(f), relayOverride: nil) { _, target in
            seen.withLock { $0.append(target) }
            return env
        }
        #expect(p.id == env.id && p.request.data.data.count == 7000)
        #expect(try f.container.pending.get(id: p.id) == p)
        let t = try #require(seen.withLock { $0.first })
        #expect(t.endpoints.map(\.absoluteString) == ["http://100.101.102.103:7465"])
        #expect(t.relay?.absoluteString == "https://relay.example.dev")
        // Fetched twice (NSE then app): the stored request is returned, no replay error.
        let again = try await f.processor.process(notice: notice(f), relayOverride: nil) { _, _ in env }
        #expect(again == p)
    }

    @Test func rejectsNoticeForOtherPhoneOrUnknownDesktop() async throws {
        let f = try Fixture()
        await #expect(throws: IncomingError.noticeMismatch) {
            try await f.processor.process(notice: notice(f, to: "someone-else"), relayOverride: nil) { _, _ in
                Issue.record("must not fetch"); throw DeliveryError.unreachable
            }
        }
        var n = notice(f)
        n.from = SoftwareTransportIdentity.generate().deviceID
        await #expect(throws: IncomingError.unknownDesktop) {
            try await f.processor.process(notice: n, relayOverride: nil) { _, _ in throw DeliveryError.unreachable }
        }
        await #expect(throws: IncomingError.noticeMismatch) {
            try await f.processor.process(notice: notice(f, id: "../x"), relayOverride: nil) { _, _ in throw DeliveryError.unreachable }
        }
    }

    @Test func fetchedEnvelopeIsVerified() async throws {
        let f = try Fixture()
        var env = try f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now + 60))
        env.ct[0] ^= 1
        let tampered = env
        await #expect(throws: IncomingError.envelope(.badSignature)) {
            try await f.processor.process(notice: notice(f), relayOverride: nil) { _, _ in tampered }
        }
    }

    @Test func fetchFailureIsReported() async throws {
        let f = try Fixture()
        await #expect(throws: IncomingError.fetchFailed) {
            try await f.processor.process(notice: notice(f), relayOverride: nil) { _, _ in throw DeliveryError.unreachable }
        }
    }

    /// Notice endpoints are unauthenticated: only Tailscale addresses, *.ts.net
    /// and hosts already known for this desktop are contacted.
    @Test func endpointFilteringAndRelay() throws {
        let f = try Fixture()
        let n = notice(f, endpoints: [
            "http://100.101.102.103:7465", "http://evil.example:7465", "http://192.168.1.5:7465",
            "http://mac.tail1234.ts.net:7465", "http://[fd7a:115c:a1e0::1]:7465", "file:///etc/passwd",
            "http://100.200.1.1:7465", // outside 100.64.0.0/10
        ], relay: false)
        let t = try f.processor.fetchTarget(for: n, relayOverride: nil)
        #expect(t.endpoints.map(\.absoluteString) == [
            "http://100.101.102.103:7465", "http://mac.tail1234.ts.net:7465", "http://[fd7a:115c:a1e0::1]:7465",
        ])
        #expect(t.relay == nil)
        let o = try f.processor.fetchTarget(for: notice(f, endpoints: nil), relayOverride: URL(string: "https://mine.example"))
        #expect(o.endpoints.map(\.absoluteString) == ["http://100.101.102.103:7465"], "no endpoints → stored ones")
        #expect(o.relay?.absoluteString == "https://mine.example")
    }

    @Test func storedNoticesForTheApp() throws {
        let f = try Fixture()
        let n = notice(f)
        try f.container.savePendingNotice(n, now: f.now)
        try f.container.savePendingNotice(n, now: f.now) // deduplicated
        #expect(f.container.pendingNotices(now: f.now + 10) == [n])
        #expect(f.container.pendingNotices(now: f.now + 200).isEmpty, "older than the 120 s stash lifetime")
        try f.container.savePendingNotice(n, now: f.now)
        f.container.removePendingNotice(id: n.id)
        #expect(f.container.pendingNotices(now: f.now).isEmpty)
    }
}

@Suite("ML-DSA-87 requests")
struct MLDSARequestTests {
    @Test func largeRequestRoundTripsThroughStore() throws {
        let f = try Fixture()
        let pk = Data(repeating: 3, count: 2592)
        let blob = try SSHPublicKey(mldsa87: pk).blob
        var ua = Data(repeating: 9, count: 32).lengthAndData
        ua.append(50)
        ua += "git".lengthAndData + "ssh-connection".lengthAndData + "publickey".lengthAndData
        ua.append(1)
        ua += "ssh-mldsa-87".lengthAndData + blob.lengthAndData
        let p = PendingRequest(id: "big", desktopID: f.desktop.deviceID, desktopName: "m", receivedAt: f.now,
                               request: SignRequest(key: blob, data: ua, expires: f.now + 60))
        try f.container.pending.save(p)
        #expect(try f.container.pending.get(id: "big") == p)
        let s = RequestDescriber.describe(p, keys: [])
        #expect(s.title == "SSH login" && s.warning == nil)
        #expect(s.keyAlgorithm == .mldsa87)
    }

    @Test func approveWithMLDSAKey() throws {
        guard #available(macOS 26, iOS 26, *) else { return }
        let f = try Fixture()
        let key = try f.keyStore.create(name: "PQ", policy: .presence, algorithm: .mldsa87)
        let data = sshsigData("git")
        let p = PendingRequest(id: "req", desktopID: f.desktop.deviceID, desktopName: "m", receivedAt: f.now,
                               request: SignRequest(key: key.blob, data: data, expires: f.now + 60))
        let responder = RequestResponder(identity: f.phone, keyStore: f.keyStore, container: f.container)
        let env = try responder.approvedEnvelope(for: p, context: nil, now: f.now)
        let resp = try JSONDecoder().decode(SignResponse.self, from: EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: f.now, replay: nil))
        #expect(resp.status == .approved)
        let blob = try #require(resp.signature?.data)
        #expect(blob.count == 4 + 12 + 4 + 4627)
        #expect(try SSHSignature.verify(blob: blob, data: data, key: key.sshPublicKey))
        try f.container.keyIndex.save([KeyIndexEntry(key)])
        let s = RequestDescriber.describe(p, keys: f.container.keyIndex.load())
        #expect(s.keyName == "PQ" && s.keyAlgorithm == .mldsa87)
    }
}
