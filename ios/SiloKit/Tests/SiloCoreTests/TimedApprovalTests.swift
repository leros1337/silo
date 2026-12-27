import Foundation
import Synchronization
import Testing
import SiloKeys
import SiloProtocol
import SiloSSH
@testable import SiloCore

/// Host keys and their signatures over `userauthData`'s session id (32 × 0x09),
/// made with golang.org/x/crypto/ssh, as the agent forwards them.
let boundHosts: [(key: Data, sig: Data)] = [
    ("AAAAC3NzaC1lZDI1NTE5AAAAIBFoUx8s+yhINJEhplL7+O2urs3w9565nk7N/5FslRw6",
     "AAAAC3NzaC1lZDI1NTE5AAAAQDWsMF9bVhVZtlp08GmcKxiLnnSmW1mIlvtNqiwX2qCf71DSF8cyof5ftCjUordqFzDUQYh0ohcKtrwT85UswwU="),
    ("AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEbKPpFV1DaGMjUdLb7EC0DwEjqRtYu8n2oTJemg446Zh5sldmfxZTN4BeLVu2oU2+azd/4J3WRLH3q9sT8bqZ4=",
     "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAABJAAAAIAxn3LkvtvYAaSjWGcJxwakxj4OSvMw3PaSp3juCK4XoAAAAIQCNpGnGl2PWmNyFfF6h96kHkTyvCk1yb5+Y4H3Om25HbA=="),
].map { (Data(base64Encoded: $0.0)!, Data(base64Encoded: $0.1)!) }

final class TestClock: Sendable {
    let state: Mutex<(now: Int64, up: Int64)>
    init(_ now: Int64) { state = Mutex((now, 5000)) }
    func advance(_ s: Int64) { state.withLock { $0.now += s; $0.up += s } }
    func set(now: Int64? = nil, up: Int64? = nil) { state.withLock { $0.now = now ?? $0.now; $0.up = up ?? $0.up } }
    var clock: TimedClock { TimedClock(now: { self.state.withLock { $0.now } }, uptime: { self.state.withLock { $0.up } }) }
}

@Suite("Timed approvals (§4.4.1)")
struct TimedApprovalTests {
    let f: Fixture
    let key: SSHKey
    let time: TestClock

    init() throws {
        f = try Fixture()
        key = try f.keyStore.create(name: "Timed", policy: .timed)
        time = TestClock(f.now)
    }

    var clock: TimedClock { time.clock }
    var signer: TimedSigner { TimedSigner(identity: f.phone, keyStore: f.keyStore, container: f.container, clock: clock) }

    func git(_ key: SSHKey? = nil, ns: String = "git", ctx: SignRequest.Context? = .init(local: true)) -> SignRequest {
        SignRequest(key: (key ?? self.key).blob, data: sshsigData(ns), expires: f.now + 7200, ctx: ctx)
    }

    func login(user: String = "git", host: Int = 0, hostbound: Data? = nil, sig: Data? = nil, forwarded: Bool = false,
               local: Bool? = true, dataKey: Data? = nil) -> SignRequest {
        SignRequest(key: key.blob, data: userauthData(user: user, key: dataKey ?? key.blob, hostKey: hostbound), expires: f.now + 7200,
                    ctx: .init(sessionBind: .init(hostKey: boundHosts[host].key, forwarded: forwarded, signature: sig ?? boundHosts[host].sig),
                               local: local))
    }

    @discardableResult
    func store(_ r: SignRequest, id: String = "r1", desktop: String? = nil) throws -> PendingRequest {
        let p = PendingRequest(id: id, desktopID: desktop ?? f.desktop.deviceID, desktopName: "mac", receivedAt: f.now, request: r)
        try f.container.pending.save(p)
        return p
    }

    func refusal(_ r: SignRequest) -> TimedRefusal? {
        if case let .failure(e) = TimedApproval.scope(of: r) { e } else { nil }
    }

    // MARK: scope

    @Test func scopes() throws {
        #expect(try TimedApproval.scope(of: git()).get() == .gitSigning)
        for (i, h) in boundHosts.enumerated() {
            let want = TimedScope.login(user: "git", hostKey: SSHFingerprint.sha256(h.key))
            #expect(try TimedApproval.scope(of: login(host: i)).get() == want)
            #expect(try TimedApproval.scope(of: login(host: i, hostbound: h.key)).get() == want)
        }
    }

    @Test func refusesWhatThePhoneCantCheck() {
        // Git signatures
        #expect(refusal(git(ns: "file")) == .unsupportedData)
        #expect(refusal(git(ctx: nil)) == .originUnknown)
        #expect(refusal(git(ctx: .init(local: false))) == .originUnknown)
        #expect(refusal(git(ctx: .init(sessionBind: .init(hostKey: nil, forwarded: true), local: true))) == .forwarded)
        #expect(refusal(git(ctx: .init(sessionBind: .init(hostKey: nil, forwarded: false), local: true))) == .forwarded)
        // Logins
        #expect(refusal(login(local: nil)) == .originUnknown, "agents before ctx.local")
        #expect(refusal(login(forwarded: true)) == .forwarded)
        #expect(refusal(login(sig: Data())) == .hostNotVerified)
        #expect(refusal(login(sig: boundHosts[1].sig)) == .hostNotVerified, "signed by another host")
        #expect(refusal(login(hostbound: githubHostKey)) == .hostNotVerified, "data names another host")
        #expect(refusal(login(dataKey: Data([1]))) == .unsupportedData)
        var other = login()
        other.data = B64(Data(other.data.data.enumerated().map { $0.offset == 4 ? 8 : $0.element })) // another session id
        #expect(refusal(other) == .hostNotVerified)
        #expect(refusal(SignRequest(key: key.blob, data: Data("junk".utf8), expires: 0, ctx: .init(local: true))) == .unsupportedData)
        // Actions
        let a = SignRequest.Action(name: "x", via: "ssh", host: "h", user: "git", hostKey: "", argv: ["ls"])
        var act = login(); act.ctx?.action = a
        #expect(refusal(act) == .action)
        act.ctx?.action = nil; act.ctx?.actionUnreadable = true
        #expect(refusal(act) == .action)
        #expect(TimedRefusal.allCases.allSatisfy { !$0.message.isEmpty })
    }

    @Test func contextRoundTrips() throws {
        let r = login()
        #expect(try JSONDecoder().decode(SignRequest.self, from: JSONEncoder.silo.encode(r)) == r)
        let old = try JSONDecoder().decode(SignRequest.self, from: Data(#"{"key":"AQ","data":"","flags":0,"expires":1,"ctx":{"local":"yes"}}"#.utf8))
        #expect(old.ctx?.local == nil, "a malformed flag never loses the request, and never counts")
    }

    // MARK: grants

    @Test func signsMatchingRequestsUntilItExpires() async throws {
        let first = try store(git())
        #expect(signer.grant(for: first) == nil, "nothing without an approval")
        let g = try f.container.startTimedApproval(for: first, key: key, seconds: 300, clock: clock)
        time.advance(299)

        let sent = Mutex<[Envelope]>([])
        let p = try store(git(), id: "r2")
        let used = await signer.sign(p) { env, target in
            sent.withLock { $0.append(env) }
            return DeliveryOutcome(url: target.endpoints[0], status: 200)
        }
        #expect(used?.id == g.id)
        let env = try #require(sent.withLock { $0.first })
        let body = try EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: f.now + 299, replay: nil)
        let resp = try JSONDecoder().decode(SignResponse.self, from: body)
        #expect(resp.status == .approved && env.id == "r2")
        #expect(try SSHSignature.verify(blob: #require(resp.signature).data, data: p.request.data.data, key: key.sshPublicKey))
        #expect(try f.container.pending.get(id: "r2") == nil)
        #expect(f.container.autoSignatures().map(\.keyName) == ["Timed"])

        time.advance(1)
        #expect(signer.grant(for: first) == nil, "expired")
        #expect(f.container.grantFiles.all().isEmpty, "and cleaned up")
    }

    @Test func coversOnlyItsScopeKeyAndDesktop() throws {
        try f.container.startTimedApproval(for: store(login()), key: key, seconds: 900, clock: clock)
        #expect(signer.grant(for: try store(login())) != nil)
        #expect(signer.grant(for: try store(git())) == nil)
        #expect(signer.grant(for: try store(login(user: "root"))) == nil)
        #expect(signer.grant(for: try store(login(host: 1))) == nil)

        try f.container.startTimedApproval(for: store(git()), key: key, seconds: 900, clock: clock)
        let key2 = try f.keyStore.create(name: "Other", policy: .timed)
        #expect(signer.grant(for: try store(git())) != nil)
        #expect(signer.grant(for: try store(git(key2))) == nil)

        var second = f.desktopRecord
        second.id = "other"
        try f.container.saveDesktop(second)
        #expect(signer.grant(for: try store(git(), desktop: "other")) == nil)
        #expect(f.container.timedGrants(clock: clock).count == 2)
    }

    @Test(arguments: [KeyPolicy.presence, .userPresence, .biometry])
    func otherKeysNeverGetOne(_ policy: KeyPolicy) throws {
        let k = try f.keyStore.create(name: "K", policy: policy)
        let p = try store(git(k))
        #expect(throws: TimedRefusal.self) { try f.container.startTimedApproval(for: p, key: k, seconds: 300, clock: clock) }
        // Not even with a grant file for it.
        let g = TimedGrant(id: "g", desktopID: p.desktopID, desktopName: "", keyID: k.id, keyName: "", scope: .gitSigning,
                           createdAt: f.now, expiresAt: f.now + 300, createdUptime: 5000)
        try f.container.grantFiles.save(g, name: "g")
        #expect(signer.grant(for: p) == nil)
    }

    @Test func onlyOfferedDurations() throws {
        let p = try store(git())
        for s in [0, -1, 120, 14_401, 86_400] as [Int64] {
            #expect(throws: TimedRefusal.self) { try f.container.startTimedApproval(for: p, key: key, seconds: s, clock: clock) }
        }
    }

    @Test func defaultIsPreselectedOnlyWhereItCanApply() {
        func pre(_ s: Int64, _ p: KeyPolicy? = .timed, _ r: SignRequest? = nil) -> Int64 {
            TimedApproval.preselected(default: s, policy: p, request: r ?? git())
        }
        #expect(TimedApproval.durations.allSatisfy { pre($0) == $0 })
        #expect(pre(900, .timed, login()) == 900)
        #expect(pre(0) == 0 && pre(86_400) == 0 && pre(-1) == 0, "not set, or not a value we offer")
        #expect(pre(900, .userPresence) == 0 && pre(900, .presence) == 0 && pre(900, nil) == 0)
        #expect(pre(900, .timed, login(forwarded: true)) == 0 && pre(900, .timed, git(ctx: nil)) == 0)
    }

    @Test func theUserChoosesTheTimes() throws {
        #expect(TimedApproval.choices(nil) == [60, 300, 900, 3600], "4 hours only on request")
        #expect(TimedApproval.choices([]) == TimedApproval.standardChoices)
        #expect(TimedApproval.choices([14_400, 60, 77]) == [60, 14_400])
        #expect(TimedApproval.choices([300], 14_400, shown: true) == [300, 14_400])
        #expect(TimedApproval.choices([300, 900], 300, shown: false) == [900])
        #expect(TimedApproval.choices([300], 300, shown: false) == [300], "one always stays")
        #expect(TimedApproval.preselected(default: 900, choices: [300], policy: .timed, request: git()) == 0, "a hidden time is never preselected")
        let g = try f.container.startTimedApproval(for: store(git()), key: key, seconds: 14_400, clock: clock)
        #expect(g.expiresAt == f.now + 14_400)
    }

    @Test func clockChangesAndRestartsDontExtendIt() throws {
        let p = try store(git())
        func start() throws { try f.container.startTimedApproval(for: p, key: key, seconds: 300, clock: clock) }
        try start()
        time.set(now: f.now + 10, up: 5300) // date set back
        #expect(signer.grant(for: p) == nil)
        time.set(now: f.now, up: 5000); try start()
        time.set(now: f.now - 3600)
        #expect(signer.grant(for: p) == nil)
        time.set(now: f.now, up: 5000); try start()
        time.set(now: f.now + 60, up: 20) // restarted
        #expect(signer.grant(for: p) == nil)
    }

    @Test func revoking() throws {
        let p = try store(git())
        let g = try f.container.startTimedApproval(for: p, key: key, seconds: 300, clock: clock)
        try f.container.startTimedApproval(for: p, key: key, seconds: 900, clock: clock)
        #expect(f.container.timedGrants(clock: clock).map { $0.id == g.id } == [false], "replaced, not added")
        f.container.revokeTimedGrants { $0.keyID == key.id }
        #expect(signer.grant(for: p) == nil)

        // Unpairing, and pairing the same desktop again.
        try f.container.startTimedApproval(for: p, key: key, seconds: 300, clock: clock)
        f.container.unpair(desktopID: f.desktop.deviceID)
        #expect(signer.grant(for: p) == nil && f.container.grantFiles.all().isEmpty)
        try f.container.saveDesktop(f.desktopRecord)
        try f.container.startTimedApproval(for: store(git()), key: key, seconds: 300, clock: clock)
        try f.container.saveDesktop(f.desktopRecord)
        #expect(f.container.timedGrants(clock: clock).isEmpty)

        try f.container.startTimedApproval(for: store(git()), key: key, seconds: 300, clock: clock)
        try Data("junk".utf8).write(to: f.container.grantFiles.directory.appendingPathComponent("x.json"))
        f.container.revokeAllTimedGrants()
        #expect(f.container.grantFiles.all().isEmpty)
    }

    // MARK: signing failures leave the request to the user

    @Test func failedDeliveryLeavesTheRequestPending() async throws {
        let p = try store(git())
        try f.container.startTimedApproval(for: p, key: key, seconds: 300, clock: clock)
        #expect(await signer.sign(p) { _, _ in throw DeliveryError.rejected(status: 404) } == nil)
        #expect(f.container.autoSignatures().isEmpty)
        #expect(await signer.sign(p) { _, _ in throw DeliveryError.unreachable } == nil)
        #expect(f.container.autoSignatures().count == 1, "it may have arrived")
        #expect(try f.container.pending.get(id: p.id) != nil)
    }

    @Test func expiredOrUnknownRequestsAreNotSigned() throws {
        var p = try store(git())
        try f.container.startTimedApproval(for: p, key: key, seconds: 300, clock: clock)
        p.request.expires = f.now - 1
        #expect(signer.grant(for: p) == nil)
        p.request.expires = f.now + 60
        f.container.pending.delete(id: p.id)
        #expect(signer.grant(for: p) == nil, "not a verified, stored request")
    }

    @Test func lockedPhoneAsks() throws {
        let p = try store(git())
        try f.container.startTimedApproval(for: p, key: key, seconds: 300, clock: clock)
        let locked = KeychainSSHKeyStore(storage: LockedStorage(), backend: SoftwareSigningBackend())
        #expect(TimedSigner(identity: f.phone, keyStore: locked, container: f.container, clock: clock).grant(for: p) == nil)
    }

    @Test func historyIsBounded() throws {
        for i in 0 ..< 60 {
            try f.container.record(AutoSignature(id: "\(i)", at: Int64(i), title: "", detail: "", desktopName: "", keyName: ""), name: "\(i)")
        }
        let all = f.container.autoSignatures()
        #expect(all.count == 50 && all.first?.at == 59)
        f.container.clearAutoSignatures()
        #expect(f.container.autoSignatures().isEmpty)
    }

    // MARK: keys and notifications

    @Test func timedKeysLiveInTheSharedStore() throws {
        let priv = InMemorySecretStorage(), shared = InMemorySecretStorage()
        let app = KeychainSSHKeyStore(storage: priv, timedStorage: shared, backend: SoftwareSigningBackend())
        let ext = KeychainSSHKeyStore(storage: shared, backend: SoftwareSigningBackend())
        let faceID = try app.create(name: "A", policy: .userPresence)
        let timed = try app.create(name: "B", policy: .timed)
        let soft = try app.createSoftware(name: "C", policy: .timed, algorithm: .ed25519)
        #expect(Set(try app.list().map(\.id)) == [faceID.id, timed.id, soft.id])
        #expect(Set(try ext.list().map(\.id)) == [timed.id, soft.id], "the extension never sees other keys")
        for k in [timed, soft] {
            let sig = try ext.signatureBlob(Data("x".utf8), key: k, context: nil)
            #expect(try SSHSignature.verify(blob: sig, data: Data("x".utf8), key: k.sshPublicKey))
        }
        try app.delete(id: timed.id)
        #expect(try ext.list().map(\.id) == [soft.id])
    }

    @Test func wireAndUIPolicy() throws {
        #expect(key.record == KeyRecord(name: "Timed", blob: B64(key.blob), policy: "presence", timed: true),
                "older desktops reject unknown policies")
        #expect(KeyPolicy.timed.laPolicy == .deviceOwnerAuthentication && !KeyPolicy.timed.allowsBackgroundApproval)
        #expect(SiloNotification.category(for: KeyPolicy.timed) == SiloNotification.categoryBiometry)
        let auto = try #require(SiloNotification.categories.first { $0.identifier == SiloNotification.categoryAutoSigned })
        #expect(auto.actions.map(\.identifier) == [SiloNotification.revokeAction])
        let g = try f.container.startTimedApproval(for: store(git()), key: key, seconds: 300, clock: clock)
        #expect(NotificationText.autoTitle(g).contains("mac") && NotificationText.autoBody(g).contains("Timed"))
    }
}

/// The keychain on a locked phone (errSecInteractionNotAllowed).
private struct LockedStorage: SecretStorage {
    struct Locked: Error {}
    func put(_ item: StoredItem, accessibility: ItemAccessibility) throws { throw Locked() }
    func get(account: String) throws -> StoredItem? { throw Locked() }
    func all() throws -> [StoredItem] { throw Locked() }
    func delete(account: String) throws { throw Locked() }
}
