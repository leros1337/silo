import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Synchronization
import Testing
import SiloProtocol
import SiloSSH
@testable import SiloKeys

/// Injectable biometric domain state.
final class FakeBiometryState: BiometryStateProvider {
    let state = Mutex<Data?>(Data([1, 1, 1]))
    let os = Mutex<Int>(27)
    func set(_ d: Data?) { state.withLock { $0 = d } }
    func currentState() -> Data? { state.withLock { $0 } }
    var osMajorVersion: Int { os.withLock { $0 } }
}

/// Backend that fails signing with a configurable error (simulates the Secure Enclave).
struct FailingBackend: SigningKeyBackend {
    let error: SendableNSError
    var isHardwareBacked: Bool { true }
    func generate(policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> (handle: Data, publicKey: Data) {
        try SoftwareSigningBackend().generate(policy: policy, algorithm: algorithm)
    }
    func sign(_ data: Data, handle: Data, algorithm: SSHKeyAlgorithm, context: LAContext?) throws -> Data {
        throw error.asNSError
    }
}

struct SendableNSError: Sendable {
    let domain: String, code: Int
    var asNSError: NSError { NSError(domain: domain, code: code) }
}

@Suite("Key policies (§4.4)")
struct KeyPolicyTests {
    @Test func orderDefaultAndWireValues() {
        #expect(KeyPolicy.allCases == [.userPresence, .biometry, .presence, .timed])
        #expect(KeyPolicy.default == .userPresence)
        #expect(KeyPolicy.userPresence.rawValue == "user_presence")
        #expect(KeyPolicy.biometry.rawValue == "biometry" && KeyPolicy.presence.rawValue == "presence")
    }

    @Test func accessControlFlags() {
        #expect(SecureEnclaveSigningBackend.flags(for: .userPresence) == [.privateKeyUsage, .userPresence])
        #expect(SecureEnclaveSigningBackend.flags(for: .biometry) == [.privateKeyUsage, .biometryCurrentSet])
        #expect(SecureEnclaveSigningBackend.flags(for: .presence) == [.privateKeyUsage])
    }

    @Test func onlyPresenceAllowsBackgroundApproval() {
        #expect(KeyPolicy.presence.allowsBackgroundApproval)
        #expect(!KeyPolicy.userPresence.allowsBackgroundApproval)
        #expect(!KeyPolicy.biometry.allowsBackgroundApproval)
    }

    @Test func authenticationPolicyPerKeyPolicy() {
        #expect(KeyPolicy.userPresence.laPolicy == .deviceOwnerAuthentication, "Face ID with passcode fallback")
        #expect(KeyPolicy.biometry.laPolicy == .deviceOwnerAuthenticationWithBiometrics)
        #expect(KeyPolicy.presence.laPolicy == nil)
    }

    @Test func userPresenceKeysWorkForBothAlgorithms() throws {
        let store = KeychainSSHKeyStore(storage: InMemorySecretStorage(), backend: SoftwareSigningBackend())
        let k = try store.create(name: "Default", policy: .userPresence)
        #expect(k.policy == .userPresence && k.record.policy == "user_presence")
        let raw = try store.sign(Data("x".utf8), keyID: k.id, context: nil)
        #expect(try SSHSignature.verify(blob: SSHSignature.blob(rawRS: raw), data: Data("x".utf8), key: k.sshPublicKey))
        if #available(macOS 26, iOS 26, *) {
            #expect(try store.create(name: "PQ", policy: .userPresence, algorithm: .mldsa87).policy == .userPresence)
        }
    }

    @Test func oldMetadataStillDecodes() throws {
        let storage = InMemorySecretStorage()
        for (id, policy) in [("bio", "biometry"), ("pres", "presence")] {
            let priv = P256.Signing.PrivateKey()
            let json = #"{"name":"\#(id)","policy":"\#(policy)","created":786000000,"publicKey":"\#(priv.publicKey.x963Representation.base64EncodedString())"}"#
            try storage.put(StoredItem(account: id, value: priv.rawRepresentation, metadata: Data(json.utf8)), accessibility: .whenUnlockedThisDeviceOnly)
        }
        let keys = try KeychainSSHKeyStore(storage: storage, backend: SoftwareSigningBackend()).list()
        #expect(Set(keys.map(\.policy)) == [.biometry, .presence], "stored policies are kept")
        #expect(keys.allSatisfy { !$0.invalidated })
    }
}

@Suite("Invalidated strict keys")
struct InvalidationTests {
    let storage = InMemorySecretStorage()
    let bio = FakeBiometryState()
    func store(_ backend: any SigningKeyBackend = SoftwareSigningBackend()) -> KeychainSSHKeyStore {
        KeychainSSHKeyStore(storage: storage, backend: backend, biometryState: bio)
    }

    @Test func domainStateChangeInvalidatesStrictKeysOnly() throws {
        let strict = try store().create(name: "Strict", policy: .biometry)
        let normal = try store().create(name: "Normal", policy: .userPresence)
        #expect(try store().checkInvalidation().isEmpty, "same state")
        bio.set(Data([2, 2, 2])) // a fingerprint was added
        #expect(try store().checkInvalidation().map(\.id) == [strict.id])
        let keys = try store().list()
        #expect(keys.first { $0.id == strict.id }?.invalidated == true, "persisted")
        #expect(keys.first { $0.id == normal.id }?.invalidated == false)
        #expect(try store().checkInvalidation().isEmpty, "reported once")
        #expect(throws: KeyStoreError.invalidated) { try store().sign(Data(), keyID: strict.id, context: nil) }
        #expect(try store().list().count == 2, "never auto-deleted")
    }

    @Test func allBiometricsRemovedInvalidates() throws {
        let strict = try store().create(name: "Strict", policy: .biometry)
        bio.set(nil)
        #expect(try store().checkInvalidation().map(\.id) == [strict.id])
    }

    @Test func checkedBeforeSigning() throws {
        let strict = try store().create(name: "Strict", policy: .biometry)
        bio.set(Data([9]))
        #expect(throws: KeyStoreError.invalidated) { try store().sign(Data(), keyID: strict.id, context: LAContext()) }
        #expect(try store().list()[0].invalidated)
    }

    /// The hash "can change exceptionally between major OS versions": re-record
    /// instead of invalidating; a real invalidation then shows up as a signing failure.
    @Test func osUpgradeReRecordsInsteadOfInvalidating() throws {
        let strict = try store().create(name: "Strict", policy: .biometry)
        bio.os.withLock { $0 = 28 }
        bio.set(Data([3]))
        #expect(try store().checkInvalidation().isEmpty)
        #expect(try store().list().first { $0.id == strict.id }?.invalidated == false)
        bio.set(Data([4]))
        #expect(try store().checkInvalidation().map(\.id) == [strict.id], "re-recorded state is compared from now on")
    }

    @Test func signingFailureAfterAuthenticationMarksStrictKeyInvalidated() throws {
        let failing = FailingBackend(error: SendableNSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed)))
        let strict = try store(failing).create(name: "Strict", policy: .biometry)
        #expect(throws: KeyStoreError.invalidated) { try store(failing).sign(Data(), keyID: strict.id, context: LAContext()) }
        #expect(try store().list()[0].invalidated)
    }

    @Test func legacyKeyWithoutStateOnlyInvalidatedBySigningFailure() throws {
        let priv = P256.Signing.PrivateKey()
        let json = #"{"name":"Old","policy":"biometry","created":786000000,"publicKey":"\#(priv.publicKey.x963Representation.base64EncodedString())"}"#
        try storage.put(StoredItem(account: "old", value: priv.rawRepresentation, metadata: Data(json.utf8)), accessibility: .whenUnlockedThisDeviceOnly)
        bio.set(Data([7, 7]))
        #expect(try store().checkInvalidation().isEmpty, "no recorded state: no comparison")
        let failing = FailingBackend(error: SendableNSError(domain: "CryptoTokenKit", code: -5)) // TKError.authenticationFailed
        #expect(throws: KeyStoreError.invalidated) { try store(failing).sign(Data(), keyID: "old", context: LAContext()) }
        #expect(try store().list()[0].invalidated)
    }

    @Test func conservativeErrorMapping() throws {
        func inv(_ e: any Error, _ authenticated: Bool = true) -> Bool { KeyInvalidation.isInvalidation(e, authenticated: authenticated) }
        #expect(inv(NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))))
        #expect(inv(NSError(domain: "CryptoTokenKit", code: -5)))
        #expect(inv(NSError(domain: "CryptoTokenKit", code: -6)), "object not found")
        #expect(inv(NSError(domain: "wrapper", code: 1, userInfo: [NSUnderlyingErrorKey: NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))])))
        #expect(!inv(NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed)), false), "only after a successful authentication")
        #expect(!inv(LAError(.userCancel)))
        #expect(!inv(LAError(.authenticationFailed)), "wrong face is not an invalidated key")
        #expect(!inv(NSError(domain: "CryptoTokenKit", code: -4)), "cancelled by user")
        #expect(!inv(CryptoKitError.incorrectParameterSize))
        // Non-strict keys are never invalidated by errors.
        let failing = FailingBackend(error: SendableNSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed)))
        let k = try store(failing).create(name: "UP", policy: .userPresence)
        #expect(throws: (any Error).self) { try store(failing).sign(Data(), keyID: k.id, context: LAContext()) }
        #expect(try store().list()[0].invalidated == false)
    }

    @Test func strictKeyRecordsStateAtCreation() throws {
        bio.set(Data([5, 5]))
        let strict = try store().create(name: "Strict", policy: .biometry)
        #expect(try store().biometryState(for: strict.id) == Data([5, 5]))
        let up = try store().create(name: "UP", policy: .userPresence)
        #expect(try store().biometryState(for: up.id) == nil)
    }
}
