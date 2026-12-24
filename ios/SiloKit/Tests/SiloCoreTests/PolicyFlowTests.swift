import Foundation
import LocalAuthentication
import Security
import Synchronization
import Testing
import UserNotifications
import SiloKeys
import SiloProtocol
import SiloSSH
@testable import SiloCore

final class TestBiometryState: BiometryStateProvider {
    let state = Mutex<Data?>(Data([1]))
    func set(_ d: Data?) { state.withLock { $0 = d } }
    func currentState() -> Data? { state.withLock { $0 } }
    var osMajorVersion: Int { 27 }
}

struct RefusingBackend: SigningKeyBackend {
    var isHardwareBacked: Bool { true }
    func generate(policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> (handle: Data, publicKey: Data) {
        try SoftwareSigningBackend().generate(policy: policy, algorithm: algorithm)
    }
    func sign(_ data: Data, handle: Data, algorithm: SSHKeyAlgorithm, context: LAContext?) throws -> Data {
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))
    }
}

@Suite("Key policies in the request flow (§4.4)")
struct PolicyFlowTests {
    func pending(_ f: Fixture, key: SSHKey) -> PendingRequest {
        PendingRequest(id: "req", desktopID: f.desktop.deviceID, desktopName: "mac", receivedAt: f.now,
                       request: SignRequest(key: key.blob, data: sshsigData("git"), expires: f.now + 60))
    }

    func response(_ f: Fixture, _ env: Envelope) throws -> [String: String] {
        try JSONSerialization.jsonObject(with: EnvelopeCrypto.open(env, as: f.desktop, from: f.phone.peer, now: f.now, replay: nil)) as! [String: String]
    }

    @Test func invalidatedStrictKeyAnswersWithError() throws {
        let f = try Fixture()
        let bio = TestBiometryState()
        let store = KeychainSSHKeyStore(storage: InMemorySecretStorage(), backend: SoftwareSigningBackend(), biometryState: bio)
        let key = try store.create(name: "Strict", policy: .biometry)
        bio.set(Data([2])) // enrolment changed
        #expect(try store.checkInvalidation().map(\.id) == [key.id])

        let responder = RequestResponder(identity: f.phone, keyStore: store, container: f.container)
        let result = try responder.approval(for: pending(f, key: key), context: LAContext(), now: f.now)
        #expect(result.keyInvalidated)
        #expect(try response(f, result.envelope) == ["status": "error", "error": "key invalidated by a Face ID change on the phone"])
        #expect(RequestResponder.invalidatedKeyError == "key invalidated by a Face ID change on the phone")

        // Summary (approval sheet / NSE) knows, via the key index.
        let summary = RequestDescriber.describe(pending(f, key: key), keys: try store.list().map(KeyIndexEntry.init))
        #expect(summary.keyInvalidated && summary.keyName == "Strict")
        #expect(RequestSummary.invalidatedKeyMessage == "This key was invalidated by a \(BiometryKind.current.name) change. Create a new key and replace it on your servers.")
        #expect(SiloNotification.category(for: summary) == SiloNotification.categoryUnknown, "only Deny on the notification")
    }

    @Test func signingFailureAfterFaceIDGivesSameResponse() throws {
        let f = try Fixture()
        let store = KeychainSSHKeyStore(storage: InMemorySecretStorage(), backend: RefusingBackend(), biometryState: TestBiometryState())
        let key = try store.create(name: "Strict", policy: .biometry)
        let responder = RequestResponder(identity: f.phone, keyStore: store, container: f.container)
        let result = try responder.approval(for: pending(f, key: key), context: LAContext(), now: f.now)
        #expect(result.keyInvalidated)
        #expect(try response(f, result.envelope)["error"] == RequestResponder.invalidatedKeyError)
        #expect(try store.list()[0].invalidated, "marked, not deleted")
    }

    @Test func userPresenceKeysAreNotOfferedBackgroundApproval() throws {
        #expect(SiloNotification.category(for: KeyPolicy.userPresence) == SiloNotification.categoryBiometry)
        #expect(SiloNotification.category(for: KeyPolicy.presence) == SiloNotification.categoryPresence)
        let cats = SiloNotification.categories
        let interactive = try #require(cats.first { $0.identifier == SiloNotification.categoryBiometry })
        let approve = try #require(interactive.actions.first { $0.identifier == SiloNotification.approveAction })
        #expect(approve.options.contains(.foreground), "opens the app for Face ID / passcode")
        let background = try #require(cats.first { $0.identifier == SiloNotification.categoryPresence })
        #expect(!(background.actions.first { $0.identifier == SiloNotification.approveAction }!.options.contains(.foreground)))
        // Summary for a user_presence key picks the interactive category.
        let f = try Fixture()
        let key = try f.keyStore.create(name: "UP", policy: .userPresence)
        let s = RequestDescriber.describe(pending(f, key: key), keys: [KeyIndexEntry(key)])
        #expect(SiloNotification.category(for: s) == SiloNotification.categoryBiometry)
    }

    @Test func keyIndexDecodesWithoutInvalidatedField() throws {
        let json = #"{"id":"a","name":"n","policy":"biometry","blob":"AAAA"}"#
        let e = try JSONDecoder().decode(KeyIndexEntry.self, from: Data(json.utf8))
        #expect(e.policy == .biometry && !e.isInvalidated)
    }

    @Test func backupTipOnlyForASingleKey() {
        #expect(KeyAdvice.showBackupTip(keyCount: 1, dismissed: false))
        #expect(!KeyAdvice.showBackupTip(keyCount: 1, dismissed: true))
        #expect(!KeyAdvice.showBackupTip(keyCount: 0, dismissed: false))
        #expect(!KeyAdvice.showBackupTip(keyCount: 2, dismissed: false))
    }

    /// The strict-policy warning and the policy names live in the app's String Catalog.
    @Test func stringCatalogHasPolicyStrings() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Silo/Localizable.xcstrings")
        let catalog = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let strings = catalog["strings"] as! [String: Any]
        func en(_ key: String) -> String? {
            ((((strings[key] as? [String: Any])?["localizations"] as? [String: Any])?["en"] as? [String: Any])?["stringUnit"] as? [String: Any])?["value"] as? String
        }
        let warning = try #require(en("policy.biometry.warning"))
        #expect(warning.contains("permanently destroys this key") && warning.contains("Keep a backup key"))
        #expect(en("policy.user_presence.name") == "%@ or passcode", "biometry name filled in at runtime")
        #expect(en("policy.biometry.name") == "%@ only, strict")
        #expect(en("policy.presence.name") == "Tap to approve")
        #expect(en("policy.timed.name") == "%@, then timed")
        #expect(en("policy.timed.warning")?.hasPrefix("Less secure than") == true)
        #expect(en("keys.backup.tip")?.contains("can't be exported or recovered") == true)
        #expect(en("key.invalidated.message").map { String(format: $0, BiometryKind.current.name) } == RequestSummary.invalidatedKeyMessage)
    }
}
