import Foundation
import Synchronization
import Testing
import SiloProtocol
@testable import SiloCore

/// Records relay calls per base URL; behaviour is configurable per URL.
final class FakeRelays: Sendable {
    enum Call: Equatable, Sendable {
        case info, register(token: String, env: String, topic: String), unregister, revoke(desktop: String, before: Int64)
        case claim(token: String), confirm(nonce: String)
    }
    struct Behaviour: Sendable {
        var info: RelayInfo? = RelayInfo(mode: "public", push: "direct", apnsTopics: ["pro.neechan.silo"])
        var infoError: RelayError? = nil
        var registerError: RelayError? = nil
        var revokeError: RelayError? = nil
        var unregisterError: RelayError? = nil
        var claimError: RelayError? = nil
        var confirmError: RelayError? = nil
    }
    struct State: Sendable {
        var behaviour: [String: Behaviour] = [:]
        var calls: [String: [Call]] = [:]
    }
    let state = Mutex(State())

    func set(_ url: String, _ change: (inout Behaviour) -> Void) {
        state.withLock { var b = $0.behaviour[url] ?? Behaviour(); change(&b); $0.behaviour[url] = b }
    }
    func calls(_ url: String) -> [Call] { state.withLock { $0.calls[url] ?? [] } }
    func clearCalls() { state.withLock { $0.calls = [:] } }

    var factory: @Sendable (URL) -> any RelayAPI { { [self] url in Client(url: url.absoluteString, relays: self) } }

    struct Client: RelayAPI {
        let url: String
        let relays: FakeRelays
        func record(_ c: Call) -> Behaviour {
            relays.state.withLock { $0.calls[url, default: []].append(c); return $0.behaviour[url] ?? Behaviour() }
        }
        func info() async throws(RelayError) -> RelayInfo {
            let b = record(.info)
            if let e = b.infoError { throw e }
            guard let i = b.info else { throw .badResponse }
            return i
        }
        func register(token: String, env: String, topic: String) async throws(RelayError) {
            if let e = record(.register(token: token, env: env, topic: topic)).registerError { throw e }
        }
        func unregister() async throws(RelayError) { if let e = record(.unregister).unregisterError { throw e } }
        func claim(token: String, env: String, topic: String) async throws(RelayError) {
            if let e = record(.claim(token: token)).claimError { throw e }
        }
        func confirmClaim(nonce: String) async throws(RelayError) {
            if let e = record(.confirm(nonce: nonce)).confirmError { throw e }
        }
        func revoke(desktop: String, before: Int64) async throws(RelayError) {
            if let e = record(.revoke(desktop: desktop, before: before)).revokeError { throw e }
        }
    }
}

final class Clock: Sendable {
    let t = Mutex<Int64>(1_764_800_000)
    func advance(_ s: Int64) { t.withLock { $0 += s } }
    var now: Int64 { t.withLock { $0 } }
}

struct RelayFixture {
    let base = try! Fixture()
    let relays = FakeRelays()
    let clock = Clock()
    let a = "https://relay-a.example"
    let b = "https://relay-b.example"
    let topic = "pro.neechan.silo"

    var manager: RelayManager {
        let clock = clock
        return RelayManager(container: base.container, identity: base.phone, topic: topic, env: "development",
                            makeClient: relays.factory, now: { clock.now })
    }

    func desktop(_ name: String, relay: String?, grant: Grant? = nil) -> DesktopRecord {
        let id = SoftwareTransportIdentity.generate()
        var d = DesktopRecord(id: id.deviceID, name: name, os: "darwin", kem: id.kemPublicKey, sig: id.signingPublicKey,
                              endpoints: ["http://100.101.102.103:7465"], relay: relay, pairedAt: Date())
        d.grant = grant
        return d
    }
}

@Suite("Relay registration and grants (§5, §6.5)")
struct RelayManagerTests {
    @Test func pairingRegistersAndSignsGrant() async throws {
        let f = RelayFixture()
        let r = await f.manager.prepare(relay: URL(string: f.a), desktopID: "DESK", token: "tok")
        let g = try #require(r.grant)
        #expect(r.warning == nil && r.info?.push == "direct")
        #expect(g.desktop == "DESK" && g.phone == f.base.phone.deviceID && g.iat == f.clock.now)
        #expect(g.verify(phoneSigningKey: f.base.phone.signingPublicKey))
        #expect(f.relays.calls(f.a) == [.info, .register(token: "tok", env: "development", topic: f.topic)])
    }

    @Test func pairingBeforeTokenStillGrantsAndRegistersLater() async throws {
        let f = RelayFixture()
        let m = f.manager
        let r = await m.prepare(relay: URL(string: f.a), desktopID: "DESK", token: nil)
        #expect(r.grant != nil && r.warning == nil)
        #expect(f.relays.calls(f.a) == [.info])
        // APNs delivers the token: registration happens then.
        var d = f.desktop("mac", relay: f.a, grant: r.grant)
        d.id = "DESK"
        let s = await m.sync(desktops: [d], token: "tok")
        #expect(s.updated.isEmpty, "desktop already holds a grant")
        #expect(f.relays.calls(f.a).last == .register(token: "tok", env: "development", topic: f.topic))
    }

    @Test func topicMismatchPairsWithoutGrant() async {
        let f = RelayFixture()
        f.relays.set(f.a) { $0.info = RelayInfo(mode: "public", push: "upstream", apnsTopics: ["com.someone.else"]) }
        let r = await f.manager.prepare(relay: URL(string: f.a), desktopID: "DESK", token: "tok")
        #expect(r.grant == nil && r.warning == .cannotNotify)
        #expect(r.warning?.message == "This relay can't send notifications to this app; requests arrive only while Silo is open")
        #expect(f.relays.calls(f.a) == [.info], "no registration at a relay that cannot push to us")
        f.relays.set(f.b) { $0.info = RelayInfo(mode: "private", push: "none", apnsTopics: [f.topic]) }
        #expect(await f.manager.prepare(relay: URL(string: f.b), desktopID: "DESK", token: "tok").warning == .cannotNotify)
    }

    @Test func registrationFailuresDoNotBlockPairing() async {
        let f = RelayFixture()
        f.relays.set(f.a) { $0.registerError = .tokenInUse }
        let r = await f.manager.prepare(relay: URL(string: f.a), desktopID: "DESK", token: "tok")
        #expect(r.grant == nil && r.warning == .registrationFailed(.tokenInUse))
        f.relays.set(f.b) { $0.infoError = .unreachable }
        let u = await f.manager.prepare(relay: URL(string: f.b), desktopID: "DESK", token: "tok")
        #expect(u.grant == nil && u.warning == .unreachable)
        let none = await f.manager.prepare(relay: nil, desktopID: "DESK", token: "tok")
        #expect(none.grant == nil && none.warning == .noRelay)
    }

    @Test func failedRegistrationIsRetriedAndGrantIssued() async {
        let f = RelayFixture()
        let m = f.manager
        f.relays.set(f.a) { $0.registerError = .rateLimited(retryAfter: 30) }
        let d = f.desktop("mac", relay: f.a)
        #expect(await m.prepare(relay: URL(string: f.a), desktopID: d.id, token: "tok").grant == nil)
        f.relays.set(f.a) { $0.registerError = nil }
        let s = await m.sync(desktops: [d], token: "tok")
        #expect(s.updated.map(\.id) == [d.id])
        #expect(s.updated.first?.grant?.desktop == d.id)
    }

    @Test func tokenChangeReRegistersEverywhereAndUpdatesGrantlessDesktops() async {
        let f = RelayFixture()
        let m = f.manager
        let g = try! Grant.sign(phone: f.base.phone, desktopID: "x", iat: 1)
        let withGrant = f.desktop("a1", relay: f.a, grant: g)
        let without = f.desktop("a2", relay: f.a)
        let onB = f.desktop("b1", relay: f.b, grant: g)
        let noRelay = f.desktop("none", relay: nil)
        let first = await m.sync(desktops: [withGrant, without, onB, noRelay], token: "old")
        #expect(first.updated.map(\.id) == [without.id])
        f.relays.clearCalls()
        let s = await m.sync(desktops: [withGrant, first.updated[0], onB, noRelay], token: "new")
        #expect(f.relays.calls(f.a).contains(.register(token: "new", env: "development", topic: f.topic)))
        #expect(f.relays.calls(f.b).contains(.register(token: "new", env: "development", topic: f.topic)))
        #expect(s.updated.isEmpty, "a2 already got its grant on the first sync")
    }

    @Test func noCallsWhenEverythingIsCurrent() async {
        let f = RelayFixture()
        let m = f.manager
        let d = f.desktop("a", relay: f.a)
        let first = await m.sync(desktops: [d], token: "tok")
        let granted = first.updated
        f.relays.clearCalls()
        _ = await m.sync(desktops: granted, token: "tok")
        #expect(f.relays.calls(f.a).isEmpty)
    }

    @Test func reRegistersAfterThirtyDays() async {
        let f = RelayFixture()
        let m = f.manager
        let d = f.desktop("a", relay: f.a, grant: try! Grant.sign(phone: f.base.phone, desktopID: "a", iat: 1))
        _ = await m.sync(desktops: [d], token: "tok")
        f.relays.clearCalls()
        f.clock.advance(29 * 86_400)
        _ = await m.sync(desktops: [d], token: "tok")
        #expect(f.relays.calls(f.a).isEmpty)
        f.clock.advance(86_400)
        _ = await m.sync(desktops: [d], token: "tok")
        #expect(f.relays.calls(f.a) == [.register(token: "tok", env: "development", topic: f.topic)])
        // State survives a new manager instance (persisted in the app-group container).
        f.relays.clearCalls()
        _ = await f.manager.sync(desktops: [d], token: "tok")
        #expect(f.relays.calls(f.a).isEmpty)
    }

    @Test func revokeOnUnpairAndQueueWhenOffline() async {
        let f = RelayFixture()
        let m = f.manager
        let online = f.desktop("on", relay: f.a)
        await m.unpaired(online)
        #expect(f.relays.calls(f.a) == [.revoke(desktop: online.id, before: f.clock.now + 1)], "§6.5: before = now + 1")

        f.relays.set(f.b) { $0.revokeError = .unreachable }
        let offline = f.desktop("off", relay: f.b)
        let t0 = f.clock.now
        await m.unpaired(offline)
        #expect(m.pendingRevocations.map(\.desktop) == [offline.id])
        f.clock.advance(100)
        await m.flushRevocations()
        #expect(m.pendingRevocations.count == 1, "still offline")
        f.relays.set(f.b) { $0.revokeError = nil }
        await m.flushRevocations()
        #expect(m.pendingRevocations.isEmpty)
        #expect(f.relays.calls(f.b).last == .revoke(desktop: offline.id, before: t0 + 1), "keeps the original unpair time")

        // Permanent rejections are dropped instead of retried forever.
        f.relays.set(f.b) { $0.revokeError = .http(404) }
        await m.unpaired(f.desktop("gone", relay: f.b))
        #expect(m.pendingRevocations.isEmpty)
        // No relay: nothing to revoke.
        await m.unpaired(f.desktop("none", relay: nil))
    }

    /// §6.4: the relay is the desktop's choice. Old records with a phone-side
    /// override decode with the override dropped; replies and fetches use the pairing relay.
    @Test func pairingRelayIsUsedAndOldOverridesAreDropped() throws {
        let f = RelayFixture()
        let d = f.desktop("mac", relay: f.a)
        var obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(d)) as! [String: Any]
        obj["relayOverride"] = f.b
        let migrated = try JSONDecoder().decode(DesktopRecord.self, from: JSONSerialization.data(withJSONObject: obj))
        #expect(migrated.relay == f.a && migrated.relayURL?.absoluteString == f.a)
        try f.base.container.desktops.save([migrated])
        let p = PendingRequest(id: "r", desktopID: d.id, desktopName: "mac", receivedAt: 0,
                               request: SignRequest(key: Data(), data: Data(), expires: .max))
        let responder = RequestResponder(identity: f.base.phone, keyStore: f.base.keyStore, container: f.base.container)
        #expect(try responder.target(for: p).relay?.absoluteString == f.a)
        let processor = IncomingRequestProcessor(identity: f.base.phone, container: f.base.container)
        let n = FetchNotice(from: d.id, to: f.base.phone.deviceID, id: "AAECAwQFBgcICQoLDA0ODw", endpoints: nil, relay: true)
        #expect(try processor.fetchTarget(for: n).relay?.absoluteString == f.a)
    }

    /// §4.4: phone_update replaces the desktop's grant, so it always carries the current one.
    @Test func phoneUpdateAlwaysCarriesCurrentGrant() throws {
        let f = RelayFixture()
        var d = DesktopRecord(id: f.base.desktop.deviceID, name: "mac", os: nil, kem: f.base.desktop.kemPublicKey,
                              sig: f.base.desktop.signingPublicKey, endpoints: [], relay: f.a, pairedAt: Date())
        d.grant = try Grant.sign(phone: f.base.phone, desktopID: d.id, iat: 42)
        let phone = PhoneInfo(name: "p").record(for: f.base.phone)
        func opened(_ d: DesktopRecord) throws -> PhoneUpdate {
            let env = try Pairing.updateEnvelope(desktop: d, identity: f.base.phone, phone: phone, keys: [], now: f.clock.now)
            return try JSONDecoder().decode(PhoneUpdate.self, from: EnvelopeCrypto.open(env, as: f.base.desktop, from: f.base.phone.peer, now: f.clock.now, replay: nil))
        }
        #expect(try opened(d).grant == d.grant, "key sync must not drop the push path")
        d.grant = nil
        #expect(try opened(d).grant == nil)
    }

    @Test func resetUnregistersEverywhere() async {
        let f = RelayFixture()
        let m = f.manager
        let d1 = f.desktop("a", relay: f.a), d2 = f.desktop("b", relay: f.b)
        _ = await m.sync(desktops: [d1, d2], token: "tok")
        f.relays.set(f.b) { $0.unregisterError = .http(404) } // already gone counts as deleted
        let failed = await m.reset(desktops: [d1, d2])
        #expect(failed.isEmpty)
        #expect(f.relays.calls(f.a).last == .unregister)
        #expect(f.relays.calls(f.b).last == .unregister)
        #expect(m.registeredRelays.isEmpty && m.pendingRevocations.isEmpty)
    }

    /// 5.1.1(v): an offline reset must not forget a registration it couldn't delete.
    @Test func resetKeepsUnreachableRelaysForRetry() async {
        let f = RelayFixture()
        let m = f.manager
        let d1 = f.desktop("a", relay: f.a), d2 = f.desktop("b", relay: f.b)
        _ = await m.sync(desktops: [d1, d2], token: "tok")
        f.relays.set(f.b) { $0.unregisterError = .unreachable }
        let failed = await m.reset(desktops: [d1, d2])
        #expect(failed == [f.b])
        #expect(m.registeredRelays == [f.b])
        // Back online: the retry deletes it.
        f.relays.set(f.b) { $0.unregisterError = nil }
        #expect(await m.reset(desktops: []).isEmpty)
        #expect(m.registeredRelays.isEmpty)
    }

    @Test func forcedResetForgetsEvenUnreachableRelays() async {
        let f = RelayFixture()
        let m = f.manager
        let d = f.desktop("b", relay: f.b)
        _ = await m.sync(desktops: [d], token: "tok")
        f.relays.set(f.b) { $0.unregisterError = .unreachable }
        #expect(await m.reset(desktops: [d], force: true) == [f.b])
        #expect(m.registeredRelays.isEmpty && m.pendingRevocations.isEmpty)
    }

    @Test func relayInfoIsRemembered() async {
        let f = RelayFixture()
        let m = f.manager
        _ = await m.prepare(relay: URL(string: f.a), desktopID: "D", token: nil)
        #expect(m.record(for: f.a)?.info?.push == "direct")
    }

    @Test func refreshInfoUpdatesRecord() async {
        let f = RelayFixture()
        f.relays.set(f.a) { $0.info = RelayInfo(mode: "private", push: "upstream", upstream: "https://silo-relay.neechan.pro", apnsTopics: [f.topic]) }
        let i = await f.manager.refreshInfo(relay: URL(string: f.a)!)
        #expect(i?.mode == "private" && f.manager.record(for: f.a)?.info?.upstream == "https://silo-relay.neechan.pro")
        f.relays.set(f.b) { $0.infoError = .unreachable }
        #expect(await f.manager.refreshInfo(relay: URL(string: f.b)!) == nil)
    }
}

@Suite("Pairing with relay grants (§5 step 2)")
struct PairingGrantFlowTests {
    func invite(_ f: RelayFixture, relay: String?) -> PairingInvite {
        PairingInvite(id: f.base.desktop.deviceID, name: "mac", os: "darwin", kem: B64(f.base.desktop.kemPublicKey),
                      sig: B64(f.base.desktop.signingPublicKey), endpoints: ["http://100.1.1.1:7465"], relay: relay,
                      secret: B64(Data(repeating: 7, count: 32)), exp: f.clock.now + 300)
    }

    func openedPairConfirm(_ f: RelayFixture, _ inv: PairingInvite, grant: Grant?) throws -> (PairConfirm, [String: Any]) {
        let phone = PhoneInfo(name: "iPhone").record(for: f.base.phone)
        let env = try Pairing.confirmEnvelope(invite: inv, identity: f.base.phone, phone: phone, keys: [], grant: grant, now: f.clock.now)
        let pt = try EnvelopeCrypto.open(env, as: f.base.desktop, from: f.base.phone.peer, now: f.clock.now, replay: nil)
        return (try JSONDecoder().decode(PairConfirm.self, from: pt), try JSONSerialization.jsonObject(with: pt) as! [String: Any])
    }

    @Test func withGrant() async throws {
        let f = RelayFixture()
        let inv = invite(f, relay: f.a)
        let r = await f.manager.prepare(relay: inv.relayURL, desktopID: inv.id, token: "tok")
        let (pc, raw) = try openedPairConfirm(f, inv, grant: r.grant)
        let g = try #require(pc.grant)
        #expect(g.desktop == f.base.desktop.deviceID && g.phone == pc.phone.id)
        #expect(g.verify(phoneSigningKey: pc.phone.sig.data), "desktop/relay can verify with the phone key from pair_confirm")
        #expect((raw["phone"] as! [String: Any])["apns"] == nil, "desktops never see the APNs token")
    }

    @Test func withoutGrantOnTopicMismatch() async throws {
        let f = RelayFixture()
        f.relays.set(f.a) { $0.info = RelayInfo(mode: "public", push: "direct", apnsTopics: ["com.example.fork"]) }
        let inv = invite(f, relay: f.a)
        let r = await f.manager.prepare(relay: inv.relayURL, desktopID: inv.id, token: "tok")
        #expect(r.warning == .cannotNotify)
        let (pc, raw) = try openedPairConfirm(f, inv, grant: r.grant)
        #expect(pc.grant == nil && raw["grant"] == nil, "grant omitted, not null")
    }

    @Test func withoutRelay() async throws {
        let f = RelayFixture()
        let inv = invite(f, relay: nil)
        let r = await f.manager.prepare(relay: inv.relayURL, desktopID: inv.id, token: "tok")
        #expect(r.grant == nil && r.warning == .noRelay)
        #expect(try openedPairConfirm(f, inv, grant: nil).0.grant == nil)
    }
}
