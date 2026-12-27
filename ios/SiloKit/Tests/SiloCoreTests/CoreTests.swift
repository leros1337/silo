import CryptoKit
import Foundation
import Testing
import SiloKeys
import SiloProtocol
import SiloSSH
@testable import SiloCore

/// github.com ECDSA host key from GitHub's published known_hosts block
/// (fingerprint SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM).
let githubHostKey = Data(base64Encoded: "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=")!

/// A paired phone + desktop with temp app-group storage.
struct Fixture {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("silo-\(UUID())")
    let desktop = SoftwareTransportIdentity.generate()
    let phone = SoftwareTransportIdentity.generate()
    let keyStore = KeychainSSHKeyStore(storage: InMemorySecretStorage(), backend: SoftwareSigningBackend())
    let now: Int64 = 1_764_800_000
    var container: AppGroupContainer { AppGroupContainer(root: dir) }
    var desktopRecord: DesktopRecord {
        DesktopRecord(id: desktop.deviceID, name: "mac-studio", os: "darwin", kem: desktop.kemPublicKey,
                      sig: desktop.signingPublicKey, endpoints: ["http://100.101.102.103:7465"],
                      relay: "https://relay.example.dev", pairedAt: Date(timeIntervalSince1970: 0))
    }

    init() throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try container.desktops.save([desktopRecord])
    }

    var processor: IncomingRequestProcessor {
        IncomingRequestProcessor(identity: phone, container: container, replay: ReplayCache(), now: { now })
    }

    func requestEnvelope(_ req: SignRequest, id: String = "AAECAwQFBgcICQoLDA0ODw", from: SoftwareTransportIdentity? = nil) throws -> Envelope {
        try EnvelopeCrypto.seal(JSONEncoder.silo.encode(req), kind: .signRequest, id: id, from: from ?? desktop, to: phone.peer, now: now)
    }

    func userInfo(_ env: Envelope) throws -> [AnyHashable: Any] {
        ["aps": ["alert": ["title": "Silo"]], "silo": try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(env))]
    }
}

func sshsigData(_ ns: String) -> Data {
    var d = Data("SSHSIG".utf8)
    d += ns.lengthAndData; d += Data().lengthAndData; d += "sha512".lengthAndData; d += Data(repeating: 1, count: 64).lengthAndData
    return d
}

func userauthData(user: String, key: Data, hostKey: Data?) -> Data {
    var d = Data(repeating: 9, count: 32).lengthAndData
    d.append(50)
    d += user.lengthAndData; d += "ssh-connection".lengthAndData
    d += (hostKey == nil ? "publickey" : "publickey-hostbound-v00@openssh.com").lengthAndData
    d.append(1)
    d += "ecdsa-sha2-nistp256".lengthAndData; d += key.lengthAndData
    if let hostKey { d += hostKey.lengthAndData }
    return d
}

@Suite("Incoming sign requests (NSE path)")
struct IncomingTests {
    @Test func storesAndDescribesRequest() throws {
        let f = try Fixture()
        let key = try f.keyStore.create(name: "GitHub", policy: .biometry)
        try f.container.keyIndex.save([KeyIndexEntry(key)])
        let req = SignRequest(key: key.blob, data: sshsigData("git"), expires: f.now + 60,
                              ctx: .init(desktop: "mac-studio", process: .init(pid: 1, name: "git", chain: ["git", "zsh"])))
        let pending = try f.processor.process(userInfo: f.userInfo(f.requestEnvelope(req)))
        #expect(pending.id == "AAECAwQFBgcICQoLDA0ODw")
        #expect(pending.desktopID == f.desktop.deviceID)
        #expect(try f.container.pending.all(now: f.now).map(\.id) == [pending.id])

        let summary = RequestDescriber.describe(pending, keys: f.container.keyIndex.load())
        #expect(summary.title == "Git signing")
        #expect(summary.keyName == "GitHub")
        #expect(summary.keyPolicy == .biometry)
        #expect(summary.warning == nil)
        #expect(summary.reportedProcess == "git ← zsh")
        #expect(NotificationText.title(summary) == "Git signing · mac-studio · key GitHub")
    }

    @Test func rejectsUnknownDesktop() throws {
        let f = try Fixture()
        let stranger = SoftwareTransportIdentity.generate()
        let env = try f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now + 60), from: stranger)
        #expect(throws: IncomingError.unknownDesktop) { try f.processor.process(userInfo: f.userInfo(env)) }
    }

    @Test func ignoresExpiredRequest() throws {
        let f = try Fixture()
        let env = try f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now - 1))
        #expect(throws: IncomingError.expired) { try f.processor.process(envelope: env) }
        #expect(try f.container.pending.all(now: f.now).isEmpty)
    }

    @Test func rejectsReplay() throws {
        let f = try Fixture()
        let p = f.processor
        let env = try f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now + 60))
        _ = try p.process(envelope: env)
        #expect(throws: IncomingError.envelope(.replay)) { try p.process(envelope: env) }
    }

    @Test func rejectsWrongKindAndBadPayload() throws {
        let f = try Fixture()
        let env = try EnvelopeCrypto.seal(Data("{}".utf8), kind: .signResponse, id: "x", from: f.desktop, to: f.phone.peer, now: f.now)
        #expect(throws: IncomingError.unexpectedKind) { try f.processor.process(envelope: env) }
        #expect(throws: IncomingError.noPayload) { try f.processor.process(userInfo: ["aps": [:]]) }
        let junk = try EnvelopeCrypto.seal(Data("not json".utf8), kind: .signRequest, id: "y", from: f.desktop, to: f.phone.peer, now: f.now)
        #expect(throws: IncomingError.badRequest) { try f.processor.process(envelope: junk) }
    }

    @Test func pendingStoreUsesSafeFilenamesAndPrunes() throws {
        let f = try Fixture()
        let r = PendingRequest(id: "../../evil", desktopID: "d", desktopName: "m", receivedAt: f.now,
                               request: SignRequest(key: Data(), data: Data(), expires: f.now + 10))
        try f.container.pending.save(r)
        #expect(try f.container.pending.get(id: "../../evil")?.id == "../../evil")
        #expect(try f.container.pending.all(now: f.now + 11).isEmpty, "expired requests are pruned")
    }
}

@Suite("Request descriptions (§7)")
struct DescriberTests {
    func pending(data: Data, key: Data = Data(), hostKey: Data? = nil) -> PendingRequest {
        PendingRequest(id: "r", desktopID: "d", desktopName: "mac-studio", receivedAt: 0,
                       request: SignRequest(key: key, data: data, expires: 60,
                                            ctx: hostKey.map { .init(sessionBind: .init(hostKey: $0, forwarded: false)) }))
    }

    @Test func sshLoginToGitHubViaHostbound() {
        let k = Data([1, 2, 3])
        let s = RequestDescriber.describe(pending(data: userauthData(user: "git", key: k, hostKey: githubHostKey), key: k), keys: [])
        #expect(s.title == "SSH login")
        #expect(s.detail == "as git to github.com")
        #expect(s.hostFingerprint == "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM")
        #expect(s.warning == nil)
    }

    @Test func sshLoginUnknownHostFromSessionBind() {
        let k = Data([1, 2, 3])
        let host = Data([7, 7, 7])
        let s = RequestDescriber.describe(pending(data: userauthData(user: "alice", key: k, hostKey: nil), key: k, hostKey: host), keys: [])
        #expect(s.detail == "as alice to unknown host \(SSHFingerprint.sha256(host)) (reported by desktop)")
    }

    /// silo-agent always serialises `session_bind.host_key` (possibly empty).
    @Test func emptySessionBindHostKeyIgnored() {
        let k = Data([1])
        let s = RequestDescriber.describe(pending(data: userauthData(user: "git", key: k, hostKey: nil), key: k, hostKey: Data()), keys: [])
        #expect(s.detail == "as git (host not identified)")
        #expect(s.hostFingerprint == nil)
        let hb = RequestDescriber.describe(pending(data: userauthData(user: "git", key: k, hostKey: githubHostKey), key: k, hostKey: Data()), keys: [])
        #expect(hb.warning == nil && hb.hostName == "github.com")
    }

    @Test func hostKeyMismatchWarns() {
        let k = Data([1])
        let s = RequestDescriber.describe(pending(data: userauthData(user: "git", key: k, hostKey: githubHostKey), key: k, hostKey: Data([9])), keys: [])
        #expect(s.warning != nil)
    }

    @Test func userauthForDifferentKeyWarns() {
        let s = RequestDescriber.describe(pending(data: userauthData(user: "git", key: Data([1]), hostKey: nil), key: Data([2])), keys: [])
        #expect(s.warning != nil)
    }

    @Test func otherNamespaceAndUnknown() {
        let file = RequestDescriber.describe(pending(data: sshsigData("file")), keys: [])
        #expect(file.title == "SSH signature")
        #expect(file.detail.contains("\"file\""))
        let unknown = RequestDescriber.describe(pending(data: Data("hello".utf8)), keys: [])
        #expect(unknown.title == "Unknown data")
        #expect(unknown.warning != nil)
    }

    @Test func customKnownHostTable() throws {
        let ssh = try Vectors.json("ssh.json")
        let hk = Data(base64Encoded: ((ssh["host_key"] as! [String: String])["blob"]!)
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "=")!
        let k = Data([1])
        let s = RequestDescriber.describe(pending(data: userauthData(user: "u", key: k, hostKey: hk), key: k), keys: [],
                                          hosts: HostNames([NamedHost(id: "x", name: "example.org", fingerprints: ["SHA256:qUSxPldadgdLEgPUF7mQ4Ue44ovhvbR30M/67dOb0Wc"])]))
        #expect(s.detail == "as u to example.org")
    }
}

@Suite("Responses and pairing")
struct ResponderTests {
    @Test func approveProducesVerifiableSignature() throws {
        let f = try Fixture()
        let key = try f.keyStore.create(name: "GitHub", policy: .presence)
        let data = sshsigData("git")
        let pending = PendingRequest(id: "req", desktopID: f.desktop.deviceID, desktopName: "mac-studio", receivedAt: f.now,
                                     request: SignRequest(key: key.blob, data: data, expires: f.now + 60))
        let responder = RequestResponder(identity: f.phone, keyStore: f.keyStore, container: f.container)
        let env = try responder.approvedEnvelope(for: pending, context: nil, now: f.now)
        #expect(env.kind == .signResponse && env.id == "req")
        let pt = try EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: f.now, replay: nil)
        let resp = try JSONDecoder().decode(SignResponse.self, from: pt)
        #expect(resp.status == .approved)
        #expect(try SSHSignature.verify(blob: resp.signature!.data, data: data, key: key.sshPublicKey))
    }

    @Test func approveUnknownKeyIsError() throws {
        let f = try Fixture()
        let pending = PendingRequest(id: "req", desktopID: f.desktop.deviceID, desktopName: "m", receivedAt: f.now,
                                     request: SignRequest(key: Data([1, 2]), data: Data(), expires: f.now + 60))
        let responder = RequestResponder(identity: f.phone, keyStore: f.keyStore, container: f.container)
        let env = try responder.approvedEnvelope(for: pending, context: nil, now: f.now)
        let resp = try JSONDecoder().decode(SignResponse.self, from: EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: f.now, replay: nil))
        #expect(resp.status == .error)
    }

    @Test func denyAndTargets() throws {
        let f = try Fixture()
        let pending = PendingRequest(id: "req", desktopID: f.desktop.deviceID, desktopName: "m", receivedAt: f.now,
                                     request: SignRequest(key: Data(), data: Data(), expires: f.now + 60,
                                                          reply: .init(endpoints: ["http://100.1.1.1:7465"], relay: false)))
        let responder = RequestResponder(identity: f.phone, keyStore: f.keyStore, container: f.container)
        let env = try responder.deniedEnvelope(for: pending, now: f.now)
        let resp = try JSONDecoder().decode(SignResponse.self, from: EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: f.now, replay: nil))
        #expect(resp == .denied)

        // reply.endpoints win over the stored endpoints; relay:false disables the relay.
        let t = try responder.target(for: pending)
        #expect(t.endpoints.map(\.absoluteString) == ["http://100.1.1.1:7465"])
        #expect(t.relay == nil)
        // Without a reply block: stored endpoints + stored relay (or the override).
        var p2 = pending; p2.request.reply = nil
        let t2 = try responder.target(for: p2)
        #expect(t2.endpoints.map(\.absoluteString) == ["http://100.101.102.103:7465"])
        #expect(t2.relay?.absoluteString == "https://relay.example.dev")
    }

    @Test func pairConfirmOpensOnDesktop() throws {
        let f = try Fixture()
        let key = try f.keyStore.create(name: "GitHub", policy: .biometry)
        let secret = Data(repeating: 5, count: 16)
        let invite = PairingInvite(id: f.desktop.deviceID, name: "mac-studio", os: "darwin",
                                   kem: B64(f.desktop.kemPublicKey), sig: B64(f.desktop.signingPublicKey),
                                   endpoints: ["http://100.1.1.1:7465"], relay: "https://relay.example.dev",
                                   secret: B64(secret), exp: f.now + 300)
        let phoneRec = PhoneInfo(name: "Alice's iPhone").record(for: f.phone)
        let grant = try Grant.sign(phone: f.phone, desktopID: f.desktop.deviceID, iat: f.now)
        let env = try Pairing.confirmEnvelope(invite: invite, identity: f.phone, phone: phoneRec, keys: [key.record], grant: grant, now: f.now)
        #expect(env.kind == .pairConfirm && env.from == f.phone.deviceID)
        let pc = try JSONDecoder().decode(PairConfirm.self, from: EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: f.now + 500, replay: nil))
        #expect(pc.secret.data == secret)
        #expect(pc.phone.id == f.phone.deviceID && pc.phone.id == DeviceID.from(signingPublicKey: pc.phone.sig.data))
        #expect(pc.grant == grant && pc.grant!.verify(phoneSigningKey: f.phone.signingPublicKey))
        #expect(pc.keys == [key.record])

        let rec = DesktopRecord(invite: invite, pairedAt: Date())
        #expect(rec.id == f.desktop.deviceID && rec.relay == "https://relay.example.dev")

        let upd = try Pairing.updateEnvelope(desktop: rec, identity: f.phone, phone: phoneRec, keys: [], now: f.now)
        let pu = try JSONDecoder().decode(PhoneUpdate.self, from: EnvelopeCrypto.open(upd, as: f.desktop, from: f.phone.peer, now: f.now, replay: nil))
        #expect(pu.keys.isEmpty && pu.phone == phoneRec)
    }

    @Test func apnsTokenHex() {
        #expect(PhoneInfo.hex(Data([0x00, 0xab, 0xff])) == "00abff")
    }
}
