import Foundation
import Testing
import SiloKeys
import SiloProtocol
@testable import SiloCore

extension Fixture {
    /// A `relay_update` sealed by the paired desktop (or `sender`) at `ts`.
    func relayUpdate(_ u: RelayUpdate, ts: Int64? = nil, from sender: SoftwareTransportIdentity? = nil) throws -> Envelope {
        try EnvelopeCrypto.seal(JSONEncoder.silo.encode(u), kind: .relayUpdate, id: DeviceID.random(),
                                from: sender ?? desktop, to: phone.peer, now: ts ?? now)
    }

    var storedDesktop: DesktopRecord? { container.desktops.load().first { $0.id == desktop.deviceID } }

    func pendingRevocations() -> [PendingRevocation] {
        RelayManager(container: container, identity: phone, topic: "t", env: "development",
                     makeClient: { _ in fatalError("not called") }).pendingRevocations
    }

    func withGrant() throws {
        var d = desktopRecord
        d.grant = try Grant.sign(phone: phone, desktopID: d.id, iat: now - 1000)
        try container.desktops.save([d])
    }
}

@Suite("relay_update wire format (§4.6)")
struct RelayUpdateWireTests {
    @Test func decodesSpecExample() throws {
        let json = #"{ "relay": "https://relay.example.com", "reply": { "endpoints": ["http://100.101.102.103:7465"], "relay": true } }"#
        let u = try JSONDecoder().decode(RelayUpdate.self, from: Data(json.utf8))
        #expect(u.relay == "https://relay.example.com")
        #expect(u.reply == SignRequest.Reply(endpoints: ["http://100.101.102.103:7465"], relay: true))
        #expect(EnvelopeKind(rawValue: "relay_update") == .relayUpdate && EnvelopeKind.relayUpdate.maxSkew == 120)
    }

    @Test func absentRelayIsOmitted() throws {
        let data = try JSONEncoder.silo.encode(RelayUpdate(relay: nil, reply: .init(endpoints: ["http://100.1.1.1:7465"], relay: false)))
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(obj["relay"] == nil && obj["reply"] != nil)
        #expect(try JSONDecoder().decode(RelayUpdate.self, from: Data("{}".utf8)) == RelayUpdate(relay: nil, reply: nil))
    }

    @Test func oldDesktopRecordsDecode() throws {
        let f = try Fixture()
        var obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(f.desktopRecord)) as! [String: Any]
        obj["relayUpdatedAt"] = nil
        obj["relayChangePending"] = nil
        let d = try JSONDecoder().decode(DesktopRecord.self, from: JSONSerialization.data(withJSONObject: obj))
        #expect(d.relayUpdatedAt == nil && !d.isRelayChangePending)
    }
}

@Suite("Incoming relay_update (§4.6)")
struct IncomingRelayUpdateTests {
    let newRelay = "https://relay-new.example"

    @Test func movesDesktopToNewRelay() throws {
        let f = try Fixture()
        try f.withGrant()
        let u = RelayUpdate(relay: newRelay, reply: .init(endpoints: ["http://100.9.9.9:7465"], relay: true))
        let r = try f.processor.handle(userInfo: f.userInfo(f.relayUpdate(u)))
        guard case let .relayChanged(d, previous) = r else { Issue.record("\(r)"); return }
        #expect(previous == ["https://relay.example.dev"])
        #expect(d.relay == newRelay && d.endpoints == ["http://100.9.9.9:7465"])
        #expect(d.grant == nil, "the grant was for the previous relay")
        #expect(d.relayUpdatedAt == f.now && d.isRelayChangePending)
        #expect(f.storedDesktop == d, "persisted for the app")
        // Old grants are revoked at the previous relay by the app (the extension doesn't call relays).
        let q = f.pendingRevocations()
        #expect(q.count == 1 && q.first?.relay == "https://relay.example.dev")
        #expect(q.first?.desktop == f.desktop.deviceID && q.first?.before == f.now + 1, "§6.5: before = now + 1")
    }

    @Test func absentRelayMeansNone() throws {
        let f = try Fixture()
        let r = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: nil, reply: .init(endpoints: [], relay: false))))
        guard case let .relayChanged(d, previous) = r else { Issue.record("\(r)"); return }
        #expect(previous == ["https://relay.example.dev"] && d.relay == nil)
        #expect(d.endpoints == ["http://100.101.102.103:7465"], "an empty list keeps the stored endpoints")
        #expect(f.storedDesktop?.relay == nil)
        #expect(f.pendingRevocations().map(\.relay) == ["https://relay.example.dev"])
    }

    @Test func sameRelayRevokesNothing() throws {
        let f = try Fixture()
        try f.withGrant()
        let r = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: "https://relay.example.dev/", reply: nil)))
        guard case let .relayChanged(d, _) = r else { Issue.record("\(r)"); return }
        #expect(d.grant == nil && d.endpoints == ["http://100.101.102.103:7465"])
        #expect(f.pendingRevocations().isEmpty)
    }

    /// §6.8: kept until the pairing is confirmed (see HeldRelayUpdateTests), not applied.
    @Test func unconfirmedDesktopIsNotAppliedYet() throws {
        let f = try Fixture()
        var d = f.desktopRecord
        d.confirmed = false
        d.pairedAt = Date(timeIntervalSince1970: TimeInterval(f.now))
        try f.container.desktops.save([d])
        guard case .relayUpdateHeld = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil))) else {
            Issue.record("expected held"); return
        }
        #expect(f.storedDesktop?.relay == "https://relay.example.dev")
    }

    @Test func unknownDesktopIsRejected() throws {
        let f = try Fixture()
        let stranger = SoftwareTransportIdentity.generate()
        #expect(throws: IncomingError.unknownDesktop) {
            try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil), from: stranger))
        }
        _ = f.container.unpair(desktopID: f.desktop.deviceID)
        #expect(throws: IncomingError.unknownDesktop) {
            try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil)))
        }
    }

    @Test(arguments: ["http://relay.example", "https://", "relay.example", "ftp://relay.example", ""])
    func nonHTTPSRelayIsRejected(relay: String) throws {
        let f = try Fixture()
        #expect(throws: IncomingError.badRequest) {
            try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: relay, reply: nil)))
        }
        #expect(f.storedDesktop?.relay == "https://relay.example.dev" && f.pendingRevocations().isEmpty)
    }

    @Test func undecodablePayloadIsRejected() throws {
        let f = try Fixture()
        let env = try f.seal(.relayUpdate, ["relay": 42])
        #expect(throws: IncomingError.badRequest) { try f.processor.handle(envelope: env) }
    }

    @Test func olderOrEqualTimestampIsIgnored() throws {
        let f = try Fixture()
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil)))
        #expect(throws: IncomingError.staleRelayUpdate) {
            try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: "https://other.example", reply: nil), ts: f.now))
        }
        #expect(throws: IncomingError.staleRelayUpdate) {
            try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: nil, reply: nil), ts: f.now - 30))
        }
        #expect(f.storedDesktop?.relay == newRelay)
        #expect(f.pendingRevocations().count == 1, "only the applied move queued a revocation")
    }

    @Test func newerTimestampApplies() throws {
        let f = try Fixture()
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil), ts: f.now - 30))
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: nil, reply: nil), ts: f.now))
        #expect(f.storedDesktop?.relay == nil && f.storedDesktop?.relayUpdatedAt == f.now)
        #expect(Set(f.pendingRevocations().map(\.relay)) == ["https://relay.example.dev", newRelay])
    }

    @Test func verifiedLikeAnyEnvelope() throws {
        let f = try Fixture()
        var tampered = try f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil))
        tampered.ct[0] ^= 1
        #expect(throws: IncomingError.envelope(.badSignature)) { try f.processor.handle(envelope: tampered) }
        // Claims to be the desktop but is signed by someone else.
        let forger = SoftwareTransportIdentity.generate()
        var forged = try f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil), from: forger)
        forged.from = f.desktop.deviceID
        #expect(throws: IncomingError.envelope(.badSignature)) { try f.processor.handle(envelope: forged) }
        let replayed = try f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil))
        let processor = f.processor // one replay cache
        _ = try processor.handle(envelope: replayed)
        #expect(throws: IncomingError.envelope(.replay)) { try processor.handle(envelope: replayed) }
        let expired = try f.relayUpdate(RelayUpdate(relay: newRelay, reply: nil), ts: f.now + 1000)
        #expect(throws: IncomingError.envelope(.expired)) { try f.processor.handle(envelope: expired) }
    }

    @Test func notificationText() {
        #expect(RelayChangeText.notificationTitle("mac") == "mac changed its relay")
        #expect(RelayChangeText.notificationBody("mac") == "Open Silo to keep receiving requests from mac.")
    }
}

@Suite("Unregistering from unused relays (§6.5)")
struct RelayCleanupTests {
    /// Registers at `relay` (now) through a sync for a desktop on it.
    func register(_ f: RelayFixture, _ relay: String) async {
        _ = await f.manager.sync(desktops: [f.desktop("x", relay: relay)], token: "tok")
        #expect(f.manager.record(for: relay)?.registeredToken == "tok")
        f.relays.clearCalls()
    }

    @Test func unregistersUnusedRelay() async {
        let f = RelayFixture()
        await register(f, f.a)
        f.clock.advance(601)
        let gone = await f.manager.cleanupUnused(desktops: [])
        #expect(gone == [f.a])
        #expect(f.relays.calls(f.a) == [.unregister])
        #expect(f.manager.record(for: f.a) == nil && f.manager.registeredRelays.isEmpty)
        f.relays.clearCalls()
        #expect(await f.manager.cleanupUnused(desktops: []).isEmpty)
        #expect(f.relays.calls(f.a).isEmpty, "done once")
    }

    @Test func keepsRelaysInUse() async {
        let f = RelayFixture()
        await register(f, f.a)
        await register(f, f.b)
        f.clock.advance(601)
        // Trailing-slash variants count as the same relay; unconfirmed desktops count too.
        var pairing = f.desktop("p", relay: f.b + "/")
        pairing.confirmed = false
        let gone = await f.manager.cleanupUnused(desktops: [f.desktop("a", relay: f.a), pairing])
        #expect(gone.isEmpty)
        #expect(f.relays.calls(f.a).isEmpty && f.relays.calls(f.b).isEmpty)
        #expect(f.manager.registeredRelays == [f.a, f.b])
    }

    @Test func keepsRecentRegistrations() async {
        let f = RelayFixture()
        await register(f, f.a)
        f.clock.advance(600)
        #expect(await f.manager.cleanupUnused(desktops: []).isEmpty, "a pairing may be in progress")
        #expect(f.relays.calls(f.a).isEmpty)
        f.clock.advance(1)
        #expect(await f.manager.cleanupUnused(desktops: []) == [f.a])
    }

    @Test(arguments: [RelayError.unreachable, .rateLimited(retryAfter: 60), .http(500), .http(503)])
    func transientFailureIsRetried(error: RelayError) async {
        let f = RelayFixture()
        await register(f, f.a)
        f.clock.advance(601)
        f.relays.set(f.a) { $0.unregisterError = error }
        #expect(await f.manager.cleanupUnused(desktops: []).isEmpty)
        #expect(f.manager.registeredRelays == [f.a], "kept for the next activation")
        f.relays.set(f.a) { $0.unregisterError = nil }
        #expect(await f.manager.cleanupUnused(desktops: []) == [f.a])
        #expect(f.relays.calls(f.a) == [.unregister, .unregister])
        #expect(f.manager.record(for: f.a) == nil)
    }

    @Test func notFoundEndsIt() async {
        let f = RelayFixture()
        await register(f, f.a)
        f.clock.advance(601)
        f.relays.set(f.a) { $0.unregisterError = .http(404) }
        #expect(await f.manager.cleanupUnused(desktops: []) == [f.a])
        #expect(f.manager.record(for: f.a) == nil)
    }

    @Test func dropsQueuedRevocationsForThatRelay() async {
        let f = RelayFixture()
        await register(f, f.a)
        RelayManager.enqueueRevocation(container: f.base.container, relay: f.a + "/", desktop: "D1", before: 1)
        RelayManager.enqueueRevocation(container: f.base.container, relay: f.b, desktop: "D2", before: 2)
        f.clock.advance(601)
        _ = await f.manager.cleanupUnused(desktops: [f.desktop("b", relay: f.b)])
        #expect(f.manager.pendingRevocations.map(\.desktop) == ["D2"], "the registration and its grants are gone")
    }

    @Test func otherRejectionStopsRetryingButKeepsRevocations() async {
        let f = RelayFixture()
        await register(f, f.a)
        RelayManager.enqueueRevocation(container: f.base.container, relay: f.a, desktop: "D1", before: 1)
        f.clock.advance(601)
        f.relays.set(f.a) { $0.unregisterError = .forbidden }
        #expect(await f.manager.cleanupUnused(desktops: []) == [f.a])
        #expect(f.manager.record(for: f.a) == nil)
        #expect(f.manager.pendingRevocations.map(\.desktop) == ["D1"], "not known to be gone: revoke still goes out")
    }

    @Test func prunesInfoOnlyRecordsWithoutCalls() async {
        let f = RelayFixture()
        _ = await f.manager.refreshInfo(relay: URL(string: f.a)!)
        _ = await f.manager.refreshInfo(relay: URL(string: f.b)!)
        f.relays.clearCalls()
        #expect(await f.manager.cleanupUnused(desktops: [f.desktop("b", relay: f.b)]).isEmpty)
        #expect(f.relays.calls(f.a).isEmpty)
        #expect(f.manager.record(for: f.a) == nil && f.manager.record(for: f.b)?.info != nil)
    }

    @Test func forgetIgnoresTheRecentGuard() async {
        let f = RelayFixture()
        await register(f, f.a)
        RelayManager.enqueueRevocation(container: f.base.container, relay: f.a, desktop: "D1", before: 1)
        #expect(await f.manager.forget(relay: f.a + "/"))
        #expect(f.relays.calls(f.a) == [.unregister])
        #expect(f.manager.record(for: f.a) == nil && f.manager.pendingRevocations.isEmpty)
    }

    @Test func forgetKeepsRecordOnTransientFailure() async {
        let f = RelayFixture()
        await register(f, f.a)
        f.relays.set(f.a) { $0.unregisterError = .unreachable }
        #expect(await f.manager.forget(relay: f.a) == false)
        #expect(f.manager.registeredRelays == [f.a], "cleanupUnused retries it later")
    }

    @Test func forgetUnregisteredRelayMakesNoCall() async {
        let f = RelayFixture()
        _ = await f.manager.refreshInfo(relay: URL(string: f.a)!)
        f.relays.clearCalls()
        #expect(await f.manager.forget(relay: f.a))
        #expect(f.relays.calls(f.a).isEmpty && f.manager.record(for: f.a) == nil)
    }

    @Test func knownRelaysListsUsedAndRegistered() async {
        let f = RelayFixture()
        await register(f, f.b)
        let d1 = f.desktop("studio", relay: f.a), d2 = f.desktop("air", relay: f.a + "/"), d3 = f.desktop("none", relay: nil)
        let known = f.manager.knownRelays(desktops: [d1, d2, d3])
        #expect(known.map(\.url) == [f.a, f.b])
        #expect(known[0].host == "relay-a.example" && !known[0].registered)
        #expect(known[0].usedBy.map(\.name) == ["air", "studio"])
        #expect(known[1].registered && known[1].usedBy.isEmpty)
    }
}
