import Foundation
import Synchronization
import Testing
import SiloKeys
import SiloProtocol
@testable import SiloCore

extension Fixture {
    func seal(_ kind: EnvelopeKind, _ payload: some Encodable, id: String = DeviceID.random()) throws -> Envelope {
        try EnvelopeCrypto.seal(JSONEncoder.silo.encode(payload), kind: kind, id: id, from: desktop, to: phone.peer, now: now)
    }
}

/// Records pair_revoke delivery attempts and answers from a script.
final class RevokeDeliveries: Sendable {
    let answers = Mutex<[Result<DeliveryOutcome, DeliveryError>]>([])
    let sent = Mutex<[(Envelope, DeliveryTarget)]>([])
    func script(_ r: [Result<DeliveryOutcome, DeliveryError>]) { answers.withLock { $0 = r } }
    var deliver: TombstoneDelivery.Deliver {
        { [self] env, target throws(DeliveryError) in
            sent.withLock { $0.append((env, target)) }
            let next = answers.withLock { $0.isEmpty ? Result<DeliveryOutcome, DeliveryError>.failure(.unreachable) : $0.removeFirst() }
            return try next.get()
        }
    }
    var envelopes: [Envelope] { sent.withLock { $0.map(\.0) } }
}

@Suite("Unpaired desktops: every envelope is dropped (§4.5)")
struct DropAfterUnpairTests {
    func unpaired() throws -> (Fixture, PendingRequest) {
        let f = try Fixture()
        // A request received while still paired…
        let env = try f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now + 60))
        let p = try f.processor.process(envelope: env)
        // …then the phone unpairs.
        _ = f.container.unpair(desktopID: f.desktop.deviceID, now: Date())
        return (f, p)
    }

    @Test func storedRequestsGoWithTheDesktop() throws {
        let (f, p) = try unpaired()
        #expect(f.container.desktops.load().isEmpty)
        #expect(try f.container.pending.get(id: p.id) == nil, "deleted at unpair")
        #expect(f.container.trustedPendingRequest(id: p.id) == nil)
        #expect(try f.container.approvableRequests(now: f.now).isEmpty)
        let responder = RequestResponder(identity: f.phone, keyStore: f.keyStore, container: f.container)
        #expect(throws: ResponderError.unknownDesktop) { try responder.target(for: p) }
    }

    @Test func allKindsFromAnUnpairedDesktopAreUnknown() throws {
        let (f, _) = try unpaired()
        let req = try f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now + 60), id: "EBESExQVFhcYGRobHB0eHw")
        let envelopes: [Envelope] = [req, try f.seal(.pairAck, PairAck(status: .paired)), try f.seal(.pairRevoke, PairRevoke(reason: "unpaired"))]
        for env in envelopes {
            // App path (envelope) and extension path (push userInfo).
            #expect(throws: IncomingError.unknownDesktop, "\(env.kind)") { try f.processor.handle(envelope: env) }
            #expect(throws: IncomingError.unknownDesktop, "\(env.kind)") { try f.processor.handle(userInfo: f.userInfo(env)) }
        }
        #expect(throws: IncomingError.unknownDesktop) { try f.processor.process(envelope: req) }
        #expect(f.container.tombstones.count == 1, "the tombstone is for delivery only, never for verification")
    }

    @Test func fetchedRequestFromUnpairedDesktopIsNeverFetched() async throws {
        let (f, p) = try unpaired()
        let n = FetchNotice(from: f.desktop.deviceID, to: f.phone.deviceID, id: p.id, endpoints: nil, relay: true)
        await #expect(throws: IncomingError.unknownDesktop) {
            try await f.processor.process(notice: n) { _, _ in Issue.record("must not fetch"); throw DeliveryError.unreachable }
        }
    }
}

@Suite("Phone unpairs: tombstone + pair_revoke delivery (§4.5)")
struct TombstoneDeliveryTests {
    let url = URL(string: "http://100.1.1.1:7465/v1/inbox")!

    func setUp() throws -> (Fixture, RevokeDeliveries) {
        let f = try Fixture()
        _ = f.container.unpair(desktopID: f.desktop.deviceID, now: Date())
        return (f, RevokeDeliveries())
    }

    @Test func tombstoneKeepsOnlyWhatDeliveryNeeds() throws {
        let (f, _) = try setUp()
        let t = try #require(f.container.tombstones.first)
        #expect(t.id == f.desktop.deviceID && t.kem == f.desktop.kemPublicKey && t.sig == f.desktop.signingPublicKey)
        #expect(t.endpoints == ["http://100.101.102.103:7465"] && t.relay == "https://relay.example.dev")
        #expect(f.container.desktops.load().isEmpty, "the desktop list shows nothing for tombstones")
    }

    @Test func acknowledgedDeliveryEndsIt() async throws {
        let (f, d) = try setUp()
        d.script([.success(DeliveryOutcome(url: url, status: 202))])
        await TombstoneDelivery.run(identity: f.phone, container: f.container, deliver: d.deliver, now: Date())
        #expect(f.container.tombstones.isEmpty)
        let env = try #require(d.envelopes.first)
        #expect(env.kind == .pairRevoke && env.to == f.desktop.deviceID && env.from == f.phone.deviceID)
        let pt = try EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: env.ts, replay: nil)
        #expect(try JSONDecoder().decode(PairRevoke.self, from: pt) == PairRevoke(reason: "unpaired"))
        let target = try #require(d.sent.withLock { $0.first?.1 })
        #expect(target.endpoints.map(\.absoluteString) == ["http://100.101.102.103:7465"])
        #expect(target.relay?.absoluteString == "https://relay.example.dev" && target.desktopID == f.desktop.deviceID)
    }

    @Test(arguments: [401, 404])
    func alreadyUnknownEndsIt(status: Int) async throws {
        let (f, d) = try setUp()
        d.script([.failure(.rejected(status: status))])
        await TombstoneDelivery.run(identity: f.phone, container: f.container, deliver: d.deliver, now: Date())
        #expect(f.container.tombstones.isEmpty)
    }

    @Test func offlineThenLaterSuccessReSealedEachTime() async throws {
        let (f, d) = try setUp()
        d.script([.failure(.unreachable)])
        await TombstoneDelivery.run(identity: f.phone, container: f.container, deliver: d.deliver, now: Date())
        #expect(f.container.tombstones.count == 1, "kept for retry")
        d.script([.success(DeliveryOutcome(url: url, status: 202, viaRelay: true))])
        await TombstoneDelivery.run(identity: f.phone, container: f.container, deliver: d.deliver, now: Date().addingTimeInterval(3600))
        #expect(f.container.tombstones.isEmpty)
        let envs = d.envelopes
        #expect(envs.count == 2)
        #expect(envs[0].id != envs[1].id, "fresh id per attempt")
        #expect(envs[1].ts > envs[0].ts, "fresh timestamp per attempt")
    }

    @Test func expiresAfterSevenDays() async throws {
        let (f, d) = try setUp()
        await TombstoneDelivery.run(identity: f.phone, container: f.container, deliver: d.deliver, now: Date().addingTimeInterval(7 * 86_400 + 1))
        #expect(f.container.tombstones.isEmpty)
        #expect(d.envelopes.isEmpty, "not even attempted after 7 days")
    }

    @Test func serverErrorsAreRetried() async throws {
        let (f, d) = try setUp()
        d.script([.failure(.unreachable)]) // DeliveryClient maps 5xx to unreachable after the relay
        await TombstoneDelivery.run(identity: f.phone, container: f.container, deliver: d.deliver, now: Date())
        #expect(f.container.tombstones.count == 1)
    }

    @Test func rePairingClearsTheTombstone() throws {
        let (f, _) = try setUp()
        try f.container.saveDesktop(f.desktopRecord)
        #expect(f.container.tombstones.isEmpty, "a fresh pairing supersedes the pending revoke")
    }
}

@Suite("Desktop unpairs the phone: incoming pair_revoke (§4.5)")
struct IncomingRevokeTests {
    @Test func removesDesktopAndItsRequests() throws {
        let f = try Fixture()
        let p = try f.processor.process(envelope: f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now + 60)))
        let r = try f.processor.handle(userInfo: f.userInfo(f.seal(.pairRevoke, PairRevoke(reason: "unpaired"))))
        guard case let .revoked(d) = r else { Issue.record("\(r)"); return }
        #expect(d.name == "mac-studio")
        #expect(f.container.desktops.load().isEmpty)
        #expect(try f.container.pending.get(id: p.id) == nil)
        #expect(f.container.tombstones.isEmpty, "nothing to send back when the desktop unpaired us")
        // Its grant revocation is queued for the app (the extension doesn't call the relay).
        let q = RelayManager(container: f.container, identity: f.phone, topic: "t", env: "development",
                             makeClient: { _ in fatalError("not called") }).pendingRevocations
        #expect(q.map(\.desktop) == [f.desktop.deviceID] && q.first?.relay == "https://relay.example.dev")
        #expect(UnpairText.unpairedByDesktop("mac-studio") == "mac-studio unpaired this iPhone")
    }

    @Test func revokeIsVerifiedLikeAnyEnvelope() throws {
        let f = try Fixture()
        var env = try f.seal(.pairRevoke, PairRevoke(reason: "unpaired"))
        env.ct[0] ^= 1
        #expect(throws: IncomingError.envelope(.badSignature)) { try f.processor.handle(envelope: env) }
        #expect(f.container.desktops.load().count == 1)
    }
}
