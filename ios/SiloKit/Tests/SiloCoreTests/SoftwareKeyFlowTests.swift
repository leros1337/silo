import Foundation
import Testing
import SiloKeys
import SiloProtocol
import SiloSSH
@testable import SiloCore

@Suite("Software keys in the protocol and UI model (§4.3, §8.2)")
struct SoftwareKeyFlowTests {
    @Test func phoneUpdateCarriesStorageOnlyForSoftwareKeys() throws {
        let f = try Fixture()
        let se = try f.keyStore.create(name: "SE", policy: .userPresence)
        let sw = try f.keyStore.createSoftware(name: "Legacy", policy: .userPresence, algorithm: .ed25519)
        let desktop = DesktopRecord(id: f.desktop.deviceID, name: "mac", os: nil, kem: f.desktop.kemPublicKey,
                                    sig: f.desktop.signingPublicKey, endpoints: [], relay: nil, pairedAt: Date())
        let env = try Pairing.updateEnvelope(desktop: desktop, identity: f.phone, phone: PhoneInfo(name: "p").record(for: f.phone),
                                             keys: [se.record, sw.record], now: f.now)
        let pt = try EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: f.now, replay: nil)
        let keys = (try JSONSerialization.jsonObject(with: pt) as! [String: Any])["keys"] as! [[String: Any]]
        #expect(keys[0]["storage"] == nil, "Secure Enclave is the default: omitted")
        #expect(keys[1]["storage"] as? String == "software")
        #expect(keys[1]["policy"] as? String == "user_presence")
    }

    @Test func approvalWithSoftwareKeyVerifies() throws {
        let f = try Fixture()
        let key = try f.keyStore.createSoftware(name: "P521", policy: .presence, algorithm: .ecdsaP521)
        let data = sshsigData("git")
        let p = PendingRequest(id: "r", desktopID: f.desktop.deviceID, desktopName: "m", receivedAt: f.now,
                               request: SignRequest(key: key.blob, data: data, expires: f.now + 60))
        let responder = RequestResponder(identity: f.phone, keyStore: f.keyStore, container: f.container)
        let resp = try JSONDecoder().decode(SignResponse.self, from: EnvelopeCrypto.open(
            responder.approvedEnvelope(for: p, context: nil, now: f.now), as: f.desktop, from: f.phone.peer, now: f.now, replay: nil))
        #expect(resp.status == .approved)
        #expect(try SSHSignature.verify(blob: resp.signature!.data, data: data, key: key.sshPublicKey))
        let s = RequestDescriber.describe(p, keys: [KeyIndexEntry(key)])
        #expect(s.keyStorage == .software && s.keyAlgorithm == .ecdsaP521)
    }

    @Test func invalidatedMessageAdaptsToStorage() {
        #expect(RequestSummary.invalidatedMessage(storage: .secureEnclave) == RequestSummary.invalidatedKeyMessage)
        #expect(RequestSummary.invalidatedMessage(storage: .software).contains("can't be decrypted anymore"))
    }

    @Test func keyIndexDecodesWithoutStorage() throws {
        let e = try JSONDecoder().decode(KeyIndexEntry.self, from: Data(#"{"id":"a","name":"n","policy":"presence","blob":"AAAA"}"#.utf8))
        #expect(e.keyStorage == .secureEnclave)
    }

    /// Exported private keys go to the clipboard only local-only, expiring after 60 s.
    @Test func sensitiveClipboardSettings() {
        let now = Date(timeIntervalSince1970: 1000)
        let c = SensitiveClipboard.policy(now: now)
        #expect(c.localOnly)
        #expect(c.expiration == Date(timeIntervalSince1970: 1060))
    }

    @Test func softwareWarningIsInTheCatalogVerbatim() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Silo/Localizable.xcstrings")
        let catalog = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let entry = (catalog["strings"] as! [String: Any])["software.warning"] as? [String: Any]
        let value = ((((entry?["localizations"] as? [String: Any])?["en"] as? [String: Any])?["stringUnit"] as? [String: Any])?["value"] as? String)
        #expect(value == "Software keys are stored encrypted on this iPhone, not inside the Secure Enclave. They can be exported, and malware on a compromised device (for example a jailbroken iPhone) could extract them. Prefer Secure Enclave keys when your servers accept them.")
    }
}
