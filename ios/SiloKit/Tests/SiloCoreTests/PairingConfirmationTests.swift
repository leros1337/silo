import Foundation
import Testing
import SiloKeys
import SiloProtocol
@testable import SiloCore

extension Fixture {
    /// The fixture desktop, but unconfirmed (just paired, waiting for the computer).
    func storeUnconfirmed(pairedAt: Date = Date()) throws -> DesktopRecord {
        var d = desktopRecord
        d.confirmed = false
        d.pairedAt = pairedAt
        try container.desktops.save([d])
        return d
    }

    func pairAck(_ status: PairAck.Status, id: String = "AAECAwQFBgcICQoLDA0ODw") throws -> Envelope {
        try EnvelopeCrypto.seal(JSONEncoder.silo.encode(PairAck(status: status)), kind: .pairAck, id: id, from: desktop, to: phone.peer, now: now)
    }
}

@Suite("Pairing confirmation (§5 step 6)")
struct PairingConfirmationTests {
    let url = URL(string: "http://100.1.1.1:7465/v1/inbox")!

    @Test func directResponseOutcomes() {
        #expect(PairingConfirmation.outcome(.success(DeliveryOutcome(url: url, status: 200))) == .confirmed)
        #expect(PairingConfirmation.outcome(.success(DeliveryOutcome(url: url, status: 202, viaRelay: true))) == .awaitingAck)
        #expect(PairingConfirmation.outcome(.failure(.rejected(status: 403))) == .declined)
        #expect(PairingConfirmation.outcome(.failure(.rejected(status: 408))) == .timedOut)
        #expect(PairingConfirmation.outcome(.failure(.rejected(status: 401))) == .failed)
        #expect(PairingConfirmation.outcome(.failure(.unreachable)) == .failed)
    }

    @Test func applyingOutcomes() throws {
        let f = try Fixture()
        let d = try f.storeUnconfirmed()
        #expect(f.container.desktops.load().first?.isConfirmed == false)
        PairingConfirmation.apply(.awaitingAck, desktopID: d.id, container: f.container)
        #expect(f.container.desktops.load().count == 1, "keep waiting for pair_ack")
        PairingConfirmation.apply(.confirmed, desktopID: d.id, container: f.container)
        #expect(f.container.desktops.load().first?.isConfirmed == true)
        for o in [PairingOutcome.declined, .timedOut, .failed] {
            _ = try f.storeUnconfirmed()
            PairingConfirmation.apply(o, desktopID: d.id, container: f.container)
            #expect(f.container.desktops.load().isEmpty, "\(o) removes the unconfirmed desktop")
        }
        #expect(PairingOutcome.declined.message == "Pairing was declined on the computer")
    }

    @Test func pairAckByPush() throws {
        let f = try Fixture()
        _ = try f.storeUnconfirmed()
        guard case let .pairing(d, status) = try f.processor.handle(envelope: f.pairAck(.paired)) else { Issue.record("expected pairing"); return }
        #expect(status == .paired && d.isConfirmed)
        #expect(f.container.desktops.load().first?.isConfirmed == true)

        let g = try Fixture()
        _ = try g.storeUnconfirmed()
        guard case .pairing(_, .declined) = try g.processor.handle(envelope: g.pairAck(.declined)) else { Issue.record("expected declined"); return }
        #expect(g.container.desktops.load().isEmpty)
        // pair_ack from a desktop we don't know: rejected.
        #expect(throws: IncomingError.unknownDesktop) { try g.processor.handle(envelope: g.pairAck(.paired, id: "EBESExQVFhcYGRobHB0eHw")) }
    }

    @Test func pairAckFromPushPayload() throws {
        let f = try Fixture()
        _ = try f.storeUnconfirmed()
        let r = try f.processor.handle(userInfo: f.userInfo(f.pairAck(.paired)))
        guard case .pairing(_, .paired) = r else { Issue.record("\(r)"); return }
    }

    @Test func unconfirmedDesktopsExpireAfterTenMinutes() throws {
        let f = try Fixture()
        let now = Date()
        var old = f.desktopRecord; old.id = "old"; old.confirmed = false; old.pairedAt = now.addingTimeInterval(-601)
        var fresh = f.desktopRecord; fresh.id = "fresh"; fresh.confirmed = false; fresh.pairedAt = now.addingTimeInterval(-540)
        var confirmed = f.desktopRecord; confirmed.id = "confirmed"; confirmed.pairedAt = now.addingTimeInterval(-86_400 * 30)
        try f.container.desktops.save([old, fresh, confirmed])
        let removed = f.container.pruneUnconfirmed(now: now)
        #expect(removed.map(\.id) == ["old"])
        #expect(Set(f.container.desktops.load().map(\.id)) == ["fresh", "confirmed"])
    }

    @Test func legacyRecordsCountAsConfirmed() throws {
        let f = try Fixture()
        var obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(f.desktopRecord)) as! [String: Any]
        obj["confirmed"] = nil
        let d = try JSONDecoder().decode(DesktopRecord.self, from: JSONSerialization.data(withJSONObject: obj))
        #expect(d.isConfirmed)
        #expect(!DesktopRecord(invite: PairingInvite(id: d.id, name: "m", os: nil, kem: B64(d.kem), sig: B64(d.sig), endpoints: [], relay: nil,
                                                    secret: B64(Data(count: 32)), exp: 0), pairedAt: Date()).isConfirmed,
                "a new pairing starts unconfirmed")
    }
}

@Suite("Requests from unconfirmed / unpaired desktops are dropped (§4.1)")
struct UnconfirmedDropTests {
    @Test func inlineRequestDropped() throws {
        let f = try Fixture()
        _ = try f.storeUnconfirmed()
        let env = try f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now + 60))
        #expect(throws: IncomingError.unconfirmedDesktop) { try f.processor.process(envelope: env) }
        #expect(throws: IncomingError.unconfirmedDesktop) { try f.processor.handle(userInfo: f.userInfo(env)) }
        #expect(try f.container.pending.all(now: f.now).isEmpty)
    }

    @Test func fetchedRequestNeverFetched() async throws {
        let f = try Fixture()
        _ = try f.storeUnconfirmed()
        let n = FetchNotice(from: f.desktop.deviceID, to: f.phone.deviceID, id: "AAECAwQFBgcICQoLDA0ODw", endpoints: nil, relay: true)
        await #expect(throws: IncomingError.unconfirmedDesktop) {
            try await f.processor.process(notice: n) { _, _ in Issue.record("must not fetch"); throw DeliveryError.unreachable }
        }
    }

    @Test func pendingFromUnpairedDesktopIsNotApprovable() throws {
        let f = try Fixture()
        let env = try f.requestEnvelope(SignRequest(key: Data(), data: Data(), expires: f.now + 60))
        _ = try f.processor.process(envelope: env)
        #expect(try f.container.approvableRequests(now: f.now).count == 1)
        try f.container.desktops.save([]) // unpaired
        #expect(try f.container.approvableRequests(now: f.now).isEmpty)
        #expect(try f.container.pending.all(now: f.now).isEmpty, "dropped, not kept around")
    }
}

@Suite("Trusted desktop label (§4.1)")
struct DesktopLabelTests {
    func pending(_ f: Fixture, reported: String?) -> PendingRequest {
        PendingRequest(id: "r", desktopID: f.desktop.deviceID, desktopName: "ignored-at-receive", receivedAt: f.now,
                       request: SignRequest(key: Data(), data: sshsigData("git"), expires: f.now + 60,
                                            ctx: reported.map { .init(desktop: $0) }))
    }

    @Test func storedNameAndFingerprintWin() throws {
        let f = try Fixture()
        let d = f.desktopRecord
        let s = RequestDescriber.describe(pending(f, reported: "totally-legit-laptop"), keys: [], desktop: d, now: Date())
        #expect(s.desktopName == "mac-studio")
        #expect(s.desktopFingerprint == PairingCodes.fingerprint(signingPublicKey: f.desktop.signingPublicKey))
        #expect(s.reportedNameMismatch == "totally-legit-laptop")
        #expect(NotificationText.title(s).contains("mac-studio") && !NotificationText.title(s).contains("totally-legit-laptop"))
        let body = NotificationText.body(s)
        #expect(body.contains(s.desktopFingerprint!))
        #expect(body.contains("Reports itself as “totally-legit-laptop”"))
        #expect(RequestSummary.reportsItselfAs("x") == "Reports itself as “x”")
    }

    @Test func matchingOrMissingReportedNameShowsNoWarning() throws {
        let f = try Fixture()
        #expect(RequestDescriber.describe(pending(f, reported: "mac-studio"), keys: [], desktop: f.desktopRecord, now: Date()).reportedNameMismatch == nil)
        #expect(RequestDescriber.describe(pending(f, reported: nil), keys: [], desktop: f.desktopRecord, now: Date()).reportedNameMismatch == nil)
        #expect(RequestDescriber.describe(pending(f, reported: ""), keys: [], desktop: f.desktopRecord, now: Date()).reportedNameMismatch == nil)
    }

    @Test func newBadgeLastsSevenDays() throws {
        let f = try Fixture()
        var d = f.desktopRecord
        let now = Date()
        d.pairedAt = now.addingTimeInterval(-6 * 86_400)
        #expect(d.isNew(now: now))
        #expect(RequestDescriber.describe(pending(f, reported: nil), keys: [], desktop: d, now: now).desktopIsNew)
        d.pairedAt = now.addingTimeInterval(-7 * 86_400 - 1)
        #expect(!d.isNew(now: now))
        #expect(!RequestDescriber.describe(pending(f, reported: nil), keys: [], desktop: d, now: now).desktopIsNew)
    }
}
