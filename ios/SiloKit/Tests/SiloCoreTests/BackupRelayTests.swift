import Foundation
import Synchronization
import Testing
import SiloKeys
import SiloProtocol
@testable import SiloCore

// §6.8 backup relays, phone side.

@Suite("Desktop record relay list (§6.8)")
struct DesktopRelayListTests {
    @Test func oldRecordsDecodeWithThePrimaryOnly() throws {
        let f = try Fixture()
        var obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(f.desktopRecord)) as! [String: Any]
        obj["backupRelays"] = nil
        let d = try JSONDecoder().decode(DesktopRecord.self, from: JSONSerialization.data(withJSONObject: obj))
        #expect(d.backupRelays == nil)
        #expect(d.relays == ["https://relay.example.dev"])
        #expect(d.relayURLs == [URL(string: "https://relay.example.dev")!])
    }

    @Test func listRoundTripsAndPrimaryStaysInRelay() throws {
        var d = try Fixture().desktopRecord
        d.setRelays(["https://a.example", "https://b.example", "https://c.example"])
        #expect(d.relay == "https://a.example" && d.backupRelays == ["https://b.example", "https://c.example"])
        let back = try JSONDecoder().decode(DesktopRecord.self, from: JSONEncoder().encode(d))
        #expect(back == d && back.relays == ["https://a.example", "https://b.example", "https://c.example"])
        // An older build reading it sees the primary in `relay` (unknown keys are ignored).
        let obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(d)) as! [String: Any]
        #expect(obj["relay"] as? String == "https://a.example")

        d.setRelays(["https://a.example"])
        #expect(d.backupRelays == nil && d.relays == ["https://a.example"])
        d.setRelays([])
        #expect(d.relay == nil && d.backupRelays == nil && d.relays.isEmpty && d.relayURLs.isEmpty)
    }

    @Test func tombstonesKeepTheWholeList() throws {
        let f = try Fixture()
        var d = f.desktopRecord
        d.setRelays(["https://relay.example.dev", "https://backup.example.net"])
        try f.container.desktops.save([d])
        let t = try #require(f.container.unpair(desktopID: d.id))
        #expect(t.relays == ["https://relay.example.dev", "https://backup.example.net"])
        // Tombstones written by older builds have no backups.
        var obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(t)) as! [String: Any]
        obj["backupRelays"] = nil
        let old = try JSONDecoder().decode(Tombstone.self, from: JSONSerialization.data(withJSONObject: obj))
        #expect(old.relays == ["https://relay.example.dev"])
    }

    @Test func pairRevokeGoesThroughEveryRelay() async throws {
        let f = try Fixture()
        var d = f.desktopRecord
        d.setRelays(["https://relay.example.dev", "https://backup.example.net"])
        try f.container.desktops.save([d])
        f.container.unpair(desktopID: d.id)
        let seen = Seen()
        await TombstoneDelivery.run(identity: f.phone, container: f.container, deliver: { _, target throws(DeliveryError) in
            seen.add(target)
            throw .unreachable
        }, now: Date(timeIntervalSince1970: TimeInterval(f.now)))
        #expect(seen.targets.first?.relays.map(\.absoluteString) == ["https://relay.example.dev", "https://backup.example.net"])
    }
}

final class Seen: @unchecked Sendable {
    private let lock = NSLock()
    private var all: [DeliveryTarget] = []
    func add(_ t: DeliveryTarget) { lock.withLock { all.append(t) } }
    var targets: [DeliveryTarget] { lock.withLock { all } }
}

@Suite("Incoming relay_update with relays (§6.8)")
struct IncomingRelayListTests {
    let primary = "https://relay.example.dev"
    let backup = "https://backup.example.net"
    let third = "https://third.example.org"

    @Test func storesTheList() throws {
        let f = try Fixture()
        try f.withGrant()
        let u = RelayUpdate(relay: primary, relays: [primary, backup], reply: .init(endpoints: [], relay: true))
        let r = try f.processor.handle(envelope: f.relayUpdate(u))
        guard case let .relayChanged(d, previous) = r else { Issue.record("\(r)"); return }
        #expect(previous == [primary])
        #expect(d.relays == [primary, backup] && d.grant == nil && d.isRelayChangePending)
        #expect(f.storedDesktop?.relays == [primary, backup])
        #expect(f.pendingRevocations().isEmpty, "no relay left the list")
    }

    @Test func revokesAtRelaysThatLeftTheList() throws {
        let f = try Fixture()
        var d = f.desktopRecord
        d.setRelays([primary, backup, third])
        try f.container.desktops.save([d])
        let u = RelayUpdate(relay: backup, relays: [backup, "https://new.example"], reply: nil)
        let r = try f.processor.handle(envelope: f.relayUpdate(u))
        guard case let .relayChanged(updated, previous) = r else { Issue.record("\(r)"); return }
        #expect(previous == [primary, backup, third])
        #expect(updated.relays == [backup, "https://new.example"])
        #expect(Set(f.pendingRevocations().map(\.relay)) == [primary, third])
        #expect(f.pendingRevocations().allSatisfy { $0.desktop == d.id && $0.before == f.now + 1 }, "§6.5: before = now + 1")
    }

    @Test func withoutRelaysIsAOneRelayList() throws {
        let f = try Fixture()
        var d = f.desktopRecord
        d.setRelays([primary, backup])
        try f.container.desktops.save([d])
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: primary, reply: nil)))
        #expect(f.storedDesktop?.relays == [primary] && f.storedDesktop?.backupRelays == nil)
        #expect(f.pendingRevocations().map(\.relay) == [backup])
    }

    @Test func noRelayRevokesAtEveryRelay() throws {
        let f = try Fixture()
        var d = f.desktopRecord
        d.setRelays([primary, backup])
        try f.container.desktops.save([d])
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: nil, reply: nil)))
        #expect(f.storedDesktop?.relays == [])
        #expect(Set(f.pendingRevocations().map(\.relay)) == [primary, backup])
    }

    @Test(arguments: [
        RelayUpdate(relay: nil, relays: ["https://a.example"], reply: nil),
        RelayUpdate(relay: "https://a.example", relays: [], reply: nil),
        RelayUpdate(relay: "https://a.example", relays: ["https://a.example", "https://b.example", "https://c.example", "https://d.example"], reply: nil),
        RelayUpdate(relay: "https://a.example", relays: ["https://b.example", "https://a.example"], reply: nil),
        RelayUpdate(relay: "https://a.example", relays: ["https://a.example", "http://b.example"], reply: nil),
        RelayUpdate(relay: "https://a.example", relays: ["https://a.example", "https://"], reply: nil),
        RelayUpdate(relay: "https://a.example", relays: ["https://a.example", "https://A.example:443/"], reply: nil),
    ])
    func invalidListsAreRejected(update: RelayUpdate) throws {
        let f = try Fixture()
        #expect(throws: IncomingError.badRequest) { try f.processor.handle(envelope: f.relayUpdate(update)) }
        #expect(f.storedDesktop?.relays == [primary] && f.pendingRevocations().isEmpty)
        #expect(f.storedDesktop?.relayUpdatedAt == nil, "nothing applied")
    }

    @Test func repliesAndFetchesUseEveryRelayInOrder() throws {
        let f = try Fixture()
        var d = f.desktopRecord
        d.setRelays([primary, backup])
        try f.container.desktops.save([d])
        let urls = [URL(string: primary)!, URL(string: backup)!]

        let responder = RequestResponder(identity: f.phone, keyStore: f.keyStore, container: f.container)
        var p = PendingRequest(id: "req", desktopID: d.id, desktopName: "m", receivedAt: f.now,
                               request: SignRequest(key: Data(), data: Data(), expires: f.now + 60))
        #expect(try responder.target(for: p).relays == urls)
        p.request.reply = .init(endpoints: [], relay: false)
        #expect(try responder.target(for: p).relays.isEmpty)

        let notice = FetchNotice(from: d.id, to: f.phone.deviceID, id: "AAECAwQFBgcICQoLDA0ODw", endpoints: [], relay: true)
        #expect(try f.processor.fetchTarget(for: notice).relays == urls)
        #expect(Pairing.target(desktop: d).relays == urls)
    }
}

@Suite("Relay manager with backup relays (§6.8)")
struct BackupRelayManagerTests {
    func desktop(_ f: RelayFixture, _ name: String, relays: [String], grant: Grant? = nil) -> DesktopRecord {
        var d = f.desktop(name, relay: nil, grant: grant)
        d.setRelays(relays)
        return d
    }

    @Test func registersAtEveryRelayAndGrantsOnce() async throws {
        let f = RelayFixture()
        let d = desktop(f, "mac", relays: [f.a, f.b])
        let r = await f.manager.sync(desktops: [d], token: "tok")
        #expect(r.updated.map(\.id) == [d.id] && r.warnings.isEmpty)
        #expect(r.updated.first?.grant?.desktop == d.id)
        let reg = FakeRelays.Call.register(token: "tok", env: "development", topic: f.topic)
        #expect(f.relays.calls(f.a) == [.info, reg])
        #expect(f.relays.calls(f.b) == [.info, reg])
        #expect(f.manager.registeredRelays == [f.a, f.b])
    }

    @Test func grantsWhenOnlyTheBackupCanNotify() async throws {
        let f = RelayFixture()
        f.relays.set(f.a) { $0.info = RelayInfo(mode: "public", push: "none", apnsTopics: []) }
        let d = desktop(f, "mac", relays: [f.a, f.b])
        let r = await f.manager.sync(desktops: [d], token: "tok")
        #expect(r.updated.map(\.id) == [d.id] && r.warnings.isEmpty)
        #expect(f.relays.calls(f.a) == [.info], "no registration where it cannot notify this app")
        #expect(f.relays.calls(f.b).contains(.register(token: "tok", env: "development", topic: f.topic)))
    }

    @Test func grantsWhenThePrimaryIsDown() async throws {
        let f = RelayFixture()
        f.relays.set(f.a) { $0.infoError = .unreachable }
        let d = desktop(f, "mac", relays: [f.a, f.b])
        let r = await f.manager.sync(desktops: [d], token: "tok")
        #expect(r.updated.map(\.id) == [d.id] && r.warnings.isEmpty)
        // The primary is retried on the next sync (registration still due there).
        f.relays.set(f.a) { $0.infoError = nil }
        f.relays.clearCalls()
        _ = await f.manager.sync(desktops: r.updated, token: "tok")
        #expect(f.relays.calls(f.a).contains(.register(token: "tok", env: "development", topic: f.topic)))
        #expect(f.relays.calls(f.b).isEmpty, "nothing due there")
    }

    @Test func noGrantWhenNoRelayCanNotify() async {
        let f = RelayFixture()
        f.relays.set(f.a) { $0.infoError = .unreachable }
        f.relays.set(f.b) { $0.info = RelayInfo(mode: "public", push: "none", apnsTopics: []) }
        let d = desktop(f, "mac", relays: [f.a, f.b])
        let r = await f.manager.sync(desktops: [d], token: "tok")
        #expect(r.updated.isEmpty)
        #expect(r.warnings[d.id] == .unreachable, "the primary's warning")
    }

    @Test func noTokenStillGrantsThroughARelayThatCanNotify() async {
        let f = RelayFixture()
        f.relays.set(f.a) { $0.info = RelayInfo(mode: "public", push: "none", apnsTopics: []) }
        let d = desktop(f, "mac", relays: [f.a, f.b])
        let r = await f.manager.sync(desktops: [d], token: nil)
        #expect(r.updated.map(\.id) == [d.id])
    }

    @Test func unpairRevokesAtEveryRelay() async {
        let f = RelayFixture()
        f.relays.set(f.b) { $0.revokeError = .unreachable }
        let d = desktop(f, "mac", relays: [f.a, f.b])
        await f.manager.unpaired(d)
        #expect(f.relays.calls(f.a) == [.revoke(desktop: d.id, before: f.clock.now + 1)])
        #expect(f.relays.calls(f.b) == [.revoke(desktop: d.id, before: f.clock.now + 1)])
        #expect(f.manager.pendingRevocations.map(\.relay) == [f.b], "queued where it failed")
    }

    @Test func revocationWhenARelayLeavesTheListAndUnregisterWhenUnused() async throws {
        let f = RelayFixture()
        let clock = f.clock
        // A desktop on [a, b], registered at both, moves to [a] (b left the list).
        var d = f.base.desktopRecord
        d.setRelays([f.a, f.b])
        try f.base.container.desktops.save([d])
        let m = f.manager
        _ = await m.sync(desktops: [d], token: "tok")
        let processor = IncomingRequestProcessor(identity: f.base.phone, container: f.base.container, replay: ReplayCache(),
                                                 now: { clock.now })
        _ = try processor.handle(envelope: f.base.relayUpdate(RelayUpdate(relay: f.a, relays: [f.a], reply: nil), ts: clock.now))
        f.relays.clearCalls()
        await m.flushRevocations()
        #expect(f.relays.calls(f.b) == [.revoke(desktop: d.id, before: clock.now + 1)])
        #expect(f.relays.calls(f.a).isEmpty)
        // No other desktop uses b: unregister there (after the grace period); a stays.
        f.clock.advance(601)
        #expect(await m.cleanupUnused(desktops: f.base.container.desktops.load()) == [f.b])
        #expect(m.registeredRelays == [f.a])
    }

    @Test func cleanupKeepsBackupsInUse() async {
        let f = RelayFixture()
        let d = desktop(f, "mac", relays: [f.a, f.b])
        _ = await f.manager.sync(desktops: [d], token: "tok")
        f.clock.advance(601)
        #expect(await f.manager.cleanupUnused(desktops: [d]).isEmpty)
        #expect(f.manager.registeredRelays == [f.a, f.b])
    }

    @Test func knownRelaysAndResetCoverBackups() async {
        let f = RelayFixture()
        let d = desktop(f, "mac", relays: [f.a, f.b])
        let known = f.manager.knownRelays(desktops: [d])
        #expect(known.map(\.url) == [f.a, f.b])
        #expect(known.allSatisfy { $0.usedBy.map(\.id) == [d.id] })
        #expect(await f.manager.reset(desktops: [d]).isEmpty)
        #expect(f.relays.calls(f.a) == [.unregister] && f.relays.calls(f.b) == [.unregister])
    }

    /// `key` follows `NormalizeRelayURL`; records stored under the old key form
    /// (trailing slashes trimmed only) are still found.
    @Test func keyNormalisationAndStoredKeys() async throws {
        #expect(RelayManager.key("HTTPS://Relay-A.Example:443/") == "https://relay-a.example")
        #expect(RelayManager.key("https://relay-a.example/") == "https://relay-a.example")
        #expect(RelayManager.key("https://relay-a.example:8443/Silo/") == "https://relay-a.example:8443/Silo")

        let f = RelayFixture()
        let legacy: [String: RelayRecord] = [
            "https://relay-a.example": RelayRecord(registeredToken: "tok", registeredAt: f.clock.now),
            "https://Relay-B.Example:443": RelayRecord(registeredToken: "tok", registeredAt: f.clock.now),
        ]
        try JSONFileStore<[String: RelayRecord]>(url: f.base.container.root.appendingPathComponent("relays.json")).save(legacy)
        let m = f.manager
        #expect(m.record(for: f.a)?.registeredToken == "tok")
        #expect(m.record(for: f.b)?.registeredToken == "tok")
        #expect(m.registeredRelays == [f.a, f.b])
        // Registration is not due again just because the key form changed.
        _ = await m.sync(desktops: [desktop(f, "mac", relays: [f.a, f.b], grant: try Grant.sign(phone: f.base.phone, desktopID: "x", iat: 1))],
                         token: "tok")
        #expect(f.relays.calls(f.a).isEmpty && f.relays.calls(f.b).isEmpty)
    }
}

@Suite("Connection status with backup relays (§6.8)")
struct BackupRelayConnectionTests {
    let at = Date(timeIntervalSince1970: 1_764_800_000)
    let r1 = "https://r1.example", r2 = "https://r2.example", r3 = "https://r3.example"

    func desktop(_ id: String, relays: [String]) -> DesktopRecord {
        var d = SiloCoreTests.desktop(id, endpoints: [], relay: nil)
        d.setRelays(relays)
        return d
    }

    @Test func aDeadBackupAloneKeepsTheCloudGreen() async {
        let p = FakeProbes(.init(relaysUp: [r1], presence: ["A": .connected]))
        let s = await ConnectionChecker.check(desktops: [desktop("A", relays: [r1, r2])], network: .wifi, probe: p.probe, at: at)
        #expect(s.relaysConnected)
        #expect(s.relays.map(\.reachable) == [true, false])
        let c = s.desktops["A"]
        #expect(c?.relays == [RelayPresenceAt(url: URL(string: r1)!, presence: .connected),
                              RelayPresenceAt(url: URL(string: r2)!, presence: .relayDown)])
        #expect(c?.relay == .connected)
        #expect(!p.calls.contains { $0.hasPrefix("presence \(r2)") }, "no presence check through a dead relay")
    }

    @Test func aDesktopWithEveryRelayDownTurnsTheCloudGray() async {
        let p = FakeProbes(.init(relaysUp: [r1]))
        let ds = [desktop("A", relays: [r1, r2]), desktop("B", relays: [r2, r3])]
        let s = await ConnectionChecker.check(desktops: ds, network: .wifi, probe: p.probe, at: at)
        #expect(!s.relaysConnected, "B reaches none of its relays")
        #expect(s.desktops["B"]?.relay == .relayDown)
        #expect(p.calls.filter { $0.hasPrefix("relay ") }.count == 3, "each relay checked once")
    }

    @Test func desktopsWithoutRelaysDoNotCount() async {
        let p = FakeProbes(.init(relaysUp: [r1]))
        let s = await ConnectionChecker.check(desktops: [desktop("A", relays: [r1]), desktop("N", relays: [])],
                                              network: .wifi, probe: p.probe, at: at)
        #expect(s.relaysConnected)
        #expect(s.desktops["N"]?.relay == .noRelay && s.desktops["N"]?.relays == [])
        let none = await ConnectionChecker.check(desktops: [desktop("N", relays: [])], network: .wifi, probe: p.probe, at: at)
        #expect(!none.relaysConnected, "false when no desktop uses a relay")
        #expect(s.usesRelays && !none.usesRelays, "the cloud shows 'nothing to check' instead of an error")
        let empty = await ConnectionChecker.check(desktops: [], network: .wifi, probe: p.probe, at: at)
        #expect(!empty.usesRelays, "fresh install: no desktop paired")
    }

    @Test func presenceIsCheckedAtEachRelay() async {
        let p = FakeProbes(.init(relaysUp: [r1, r2], presenceAt: ["\(r1)|A": .notConnected, "\(r2)|A": .connected]))
        let s = await ConnectionChecker.check(desktops: [desktop("A", relays: [r1, r2])], network: .wifi, probe: p.probe, at: at)
        #expect(s.desktops["A"]?.relays.map(\.presence) == [.notConnected, .connected])
        #expect(s.desktops["A"]?.relay == .connected, "connected if any relay says so")
    }

    @Test(arguments: [
        ([RelayPresence](), RelayPresence.noRelay),
        ([.connected, .relayDown], .connected),
        ([.notConnected, .connected], .connected),
        ([.notConnected, .relayDown], .notConnected),
        ([.notConnected, .notConnected], .notConnected),
        ([.notConnected, .unknown], .unknown),
        ([.unknown, .relayDown], .unknown),
        ([.relayDown, .relayDown], .relayDown),
    ])
    func summaryPresence(parts: [RelayPresence], expected: RelayPresence) {
        let c = DesktopConnection(direct: .noEndpoints, viaTailnet: false,
                                  relays: parts.enumerated().map { RelayPresenceAt(url: URL(string: "https://r\($0.offset).example")!, presence: $0.element) })
        #expect(c.relay == expected)
    }
}

/// §6.8: a `relay_update` can overtake the `pair_ack` that confirms a new pairing.
@Suite("relay_update before the pairing is confirmed (§6.8)")
struct HeldRelayUpdateTests {
    let primary = "https://relay.example.dev"
    let backup = "https://backup.example.net"

    func unconfirmed(_ f: Fixture) throws {
        _ = try f.storeUnconfirmed(pairedAt: Date(timeIntervalSince1970: TimeInterval(f.now)))
    }

    @Test func keptUntilPairAckThenApplied() throws {
        let f = try Fixture()
        try unconfirmed(f)
        let processor = f.processor // one replay cache
        let u = RelayUpdate(relay: backup, relays: [backup, primary], reply: .init(endpoints: ["http://100.9.9.9:7465"], relay: true))
        let r = try processor.handle(envelope: f.relayUpdate(u, ts: f.now - 5))
        guard case let .relayUpdateHeld(held) = r else { Issue.record("\(r)"); return }
        #expect(held.id == f.desktop.deviceID)
        #expect(f.storedDesktop?.relays == [primary] && f.storedDesktop?.isConfirmed == false, "not applied yet")
        #expect(f.container.heldRelayUpdate(desktopID: f.desktop.deviceID)?.relays == [backup, primary])

        guard case let .pairing(d, .paired) = try processor.handle(envelope: f.pairAck(.paired)) else { Issue.record("pairing"); return }
        #expect(d.isConfirmed && d.relays == [backup, primary] && d.endpoints == ["http://100.9.9.9:7465"])
        #expect(d.isRelayChangePending && d.grant == nil && d.relayUpdatedAt == f.now - 5)
        #expect(f.storedDesktop == d)
        #expect(f.container.heldRelayUpdate(desktopID: d.id) == nil, "used once")
        #expect(f.pendingRevocations().isEmpty, "the primary stays in the list")
    }

    @Test func appliedOnTheDirectConfirmationToo() throws {
        let f = try Fixture()
        try unconfirmed(f)
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: backup, reply: nil)))
        PairingConfirmation.apply(.confirmed, desktopID: f.desktop.deviceID, container: f.container)
        #expect(f.storedDesktop?.isConfirmed == true && f.storedDesktop?.relays == [backup])
        #expect(f.storedDesktop?.isRelayChangePending == true)
        #expect(f.pendingRevocations().map(\.relay) == [primary], "the pairing relay left the list")
        #expect(f.container.heldRelayUpdate(desktopID: f.desktop.deviceID) == nil)
    }

    @Test func droppedWhenDeclined() throws {
        let f = try Fixture()
        try unconfirmed(f)
        let processor = f.processor
        _ = try processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: backup, reply: nil)))
        guard case .pairing(_, .declined) = try processor.handle(envelope: f.pairAck(.declined)) else { Issue.record("declined"); return }
        #expect(f.container.desktops.load().isEmpty)
        #expect(f.container.heldRelayUpdate(desktopID: f.desktop.deviceID) == nil)
        #expect(f.pendingRevocations().isEmpty)
    }

    @Test func droppedWhenThePairingExpiresOrIsRemoved() throws {
        let f = try Fixture()
        try unconfirmed(f)
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: backup, reply: nil)))
        f.container.pruneUnconfirmed(now: Date(timeIntervalSince1970: TimeInterval(f.now) + 601))
        #expect(f.container.desktops.load().isEmpty && f.container.heldRelayUpdate(desktopID: f.desktop.deviceID) == nil)

        try unconfirmed(f)
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: backup, reply: nil)))
        PairingConfirmation.apply(.timedOut, desktopID: f.desktop.deviceID, container: f.container)
        #expect(f.container.heldRelayUpdate(desktopID: f.desktop.deviceID) == nil)
    }

    @Test func onlyTheNewestIsKept() throws {
        let f = try Fixture()
        try unconfirmed(f)
        let processor = f.processor
        _ = try processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: backup, reply: nil), ts: f.now))
        #expect(throws: IncomingError.staleRelayUpdate) {
            try processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: "https://older.example", reply: nil), ts: f.now - 10))
        }
        #expect(f.container.heldRelayUpdate(desktopID: f.desktop.deviceID)?.relays == [backup])
        _ = try processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: "https://newer.example", reply: nil), ts: f.now + 1))
        #expect(f.container.heldRelayUpdate(desktopID: f.desktop.deviceID)?.relays == ["https://newer.example"])
    }

    /// The NSE reads the desktop as unconfirmed, then the app confirms it (direct
    /// 200) before the NSE keeps the update: it must still be applied at once.
    @Test func confirmationDuringProcessingStillApplies() throws {
        let f = try Fixture()
        try unconfirmed(f)
        let container = f.container, id = f.desktop.deviceID, t = f.now
        let calls = Mutex(0)
        // `now` is read once while loading the desktop and again before opening the envelope:
        // the app's confirmation lands in between.
        let processor = IncomingRequestProcessor(identity: f.phone, container: container, replay: ReplayCache(), now: {
            if calls.withLock({ $0 += 1; return $0 }) == 2 { container.markConfirmed(desktopID: id) }
            return t
        })
        let r = try processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: backup, reply: nil)))
        guard case let .relayChanged(d, _) = r else { Issue.record("\(r)"); return }
        #expect(d.relays == [backup] && d.isRelayChangePending)
        #expect(f.storedDesktop?.relays == [backup] && f.container.heldRelayUpdate(desktopID: id) == nil)
    }

    /// On activation the app applies anything kept for a desktop that is confirmed by now.
    @Test func keptUpdatesOfConfirmedDesktopsAreAppliedOnActivation() throws {
        let f = try Fixture()
        try unconfirmed(f)
        _ = try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: backup, reply: nil)))
        #expect(f.container.applyHeldRelayUpdates(now: Date(timeIntervalSince1970: TimeInterval(f.now))).isEmpty, "still unconfirmed")
        var d = try #require(f.storedDesktop)
        d.confirmed = true // confirmed without seeing the kept update (the race above)
        try f.container.replaceDesktop(d)
        let applied = f.container.applyHeldRelayUpdates(now: Date(timeIntervalSince1970: TimeInterval(f.now)))
        #expect(applied.map(\.relays) == [[backup]])
        #expect(f.storedDesktop?.relays == [backup] && f.storedDesktop?.isRelayChangePending == true)
        #expect(f.container.heldRelayUpdate(desktopID: d.id) == nil)
        #expect(f.pendingRevocations().map(\.before) == [f.now + 1])
    }

    @Test func invalidOrForgedUpdatesAreNotKept() throws {
        let f = try Fixture()
        try unconfirmed(f)
        #expect(throws: IncomingError.badRequest) {
            try f.processor.handle(envelope: f.relayUpdate(RelayUpdate(relay: backup, relays: [primary], reply: nil)))
        }
        var forged = try f.relayUpdate(RelayUpdate(relay: backup, reply: nil), from: SoftwareTransportIdentity.generate())
        forged.from = f.desktop.deviceID
        #expect(throws: IncomingError.envelope(.badSignature)) { try f.processor.handle(envelope: forged) }
        #expect(f.container.heldRelayUpdate(desktopID: f.desktop.deviceID) == nil)
    }
}
