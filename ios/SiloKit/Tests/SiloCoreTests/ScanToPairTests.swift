import Foundation
import Testing
import SiloKeys
import SiloProtocol
@testable import SiloCore

@Suite("Scan to pair with a compact link (§5)")
struct ScanToPairTests {
    @Test func scannedLinkPairs() async throws {
        let f = RelayFixture()
        let secret = Data((0 ..< 16).map { UInt8($0 * 7 & 0xff) })
        // What silo-agent pair encodes into the QR code.
        let desktopSide = PairingInvite(id: f.base.desktop.deviceID, name: "mac-studio", os: "darwin",
                                        kem: B64(f.base.desktop.kemPublicKey), sig: B64(f.base.desktop.signingPublicKey),
                                        endpoints: ["http://100.64.0.10:7465"], relay: f.a, secret: B64(secret),
                                        exp: f.clock.now + 300)
        let scanned = try desktopSide.compactURL()
        #expect(scanned.hasPrefix("silo://p/"))

        // The phone: QR text → invite (same parser as paste and deep links).
        let invite = try PairingInvite.parse(scanned, now: f.clock.now)
        #expect(invite.id == f.base.desktop.deviceID && invite.relay == f.a && invite.endpoints == ["http://100.64.0.10:7465"])
        #expect(PairingCodes.fingerprint(signingPublicKey: invite.sig.data) == f.base.desktopRecord.fingerprint)

        // Relay registration + grant, unconfirmed record, pair_confirm.
        let relay = await f.manager.prepare(relay: invite.relayURL, desktopID: invite.id, token: "tok")
        let grant = try #require(relay.grant)
        try f.base.container.saveDesktop(DesktopRecord(invite: invite, pairedAt: Date()))
        #expect(f.base.container.desktops.load().first { $0.id == invite.id }?.isConfirmed == false)
        let phone = PhoneInfo(name: "iPhone").record(for: f.base.phone)
        let env = try Pairing.confirmEnvelope(invite: invite, identity: f.base.phone, phone: phone, keys: [], grant: grant, now: f.clock.now)
        #expect(Pairing.target(invite: invite).endpoints.map(\.absoluteString) == ["http://100.64.0.10:7465"])

        // The desktop opens it and checks the 16-byte secret; both screens show the same SAS.
        let pc = try JSONDecoder().decode(PairConfirm.self, from: EnvelopeCrypto.open(env, as: f.base.desktop, from: f.base.phone.peer,
                                                                                         now: f.clock.now, replay: nil))
        #expect(pc.secret.data == secret)
        let phoneSAS = try #require(Optional(PairingCodes.sas(desktopID: invite.id, phoneID: f.base.phone.deviceID, secret: invite.secret.data)))
        #expect(phoneSAS == PairingCodes.sas(desktopID: f.base.desktop.deviceID, phoneID: pc.phone.id, secret: pc.secret.data))

        // Desktop says yes: confirmed.
        PairingConfirmation.apply(.confirmed, desktopID: invite.id, container: f.base.container)
        #expect(f.base.container.desktops.load().first { $0.id == invite.id }?.isConfirmed == true)
    }
}
