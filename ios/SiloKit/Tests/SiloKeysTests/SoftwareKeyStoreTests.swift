import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Testing
import SiloProtocol
import SiloSSH
@testable import SiloKeys

/// Wrapping-key backend that refuses to open (like an invalidated strict SE key).
struct RefusingWrapBackend: SigningKeyBackend {
    var isHardwareBacked: Bool { true }
    func generate(policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws -> (handle: Data, publicKey: Data) {
        try SoftwareSigningBackend().generate(policy: policy, algorithm: algorithm)
    }
    func sign(_ data: Data, handle: Data, algorithm: SSHKeyAlgorithm, context: LAContext?) throws -> Data { Data() }
    func generateWrappingKey(policy: KeyPolicy) throws -> (handle: Data, publicKey: Data) {
        try SoftwareSigningBackend().generateWrappingKey(policy: policy)
    }
    func unwrap(_ sealed: SealedSoftwareKey, handle: Data, aad: Data, context: LAContext?) throws -> Data {
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))
    }
}

@Suite("Software keys in the key store (§8.2)")
struct SoftwareKeyStoreTests {
    let storage = InMemorySecretStorage()
    let bio = FakeBiometryState()
    func store(_ backend: any SigningKeyBackend = SoftwareSigningBackend()) -> KeychainSSHKeyStore {
        KeychainSSHKeyStore(storage: storage, backend: backend, biometryState: bio)
    }

    @Test(arguments: KeyPolicy.allCases)
    func wrapUnwrapRoundTripPerPolicy(policy: KeyPolicy) throws {
        for alg in SSHKeyAlgorithm.software {
            let key = try store().createSoftware(name: "\(alg)", policy: policy, algorithm: alg)
            #expect(key.storage == .software && key.algorithm == alg && key.policy == policy)
            #expect(key.record.storage == .software)
            let data = Data("SSHSIG software".utf8)
            let blob = try store().signatureBlob(data, key: key, context: nil)
            #expect(try SSHSignature.verify(blob: blob, data: data, key: key.sshPublicKey), "\(alg) \(policy)")
        }
        #expect(try store().list().count == SSHKeyAlgorithm.software.count)
    }

    @Test func ciphertextOnlyInKeychainAndPlaintextWipedAfterUse() throws {
        let file = try Vectors.json("software_keys.json")
        let o = (file["openssh"] as! [[String: Any]])[0]
        let imported = try OpenSSHPrivateKey.parse(o["unencrypted"] as! String, passphrase: nil)
        let key = try store().importSoftware(name: "Imported", policy: .userPresence, key: imported)
        #expect(key.blob == b64u(o["blob"] as! String))
        let item = try #require(try storage.get(account: key.id))
        #expect(item.value.range(of: imported.privateKey) == nil, "private bytes are sealed, not stored")

        var captured: SecretBox?
        let size = try store().withUnwrappedPrivateKey(keyID: key.id, context: nil) { box -> Int in
            captured = box
            #expect(box.bytes == imported.privateKey)
            return box.bytes.count
        }
        #expect(size == 32)
        #expect(captured?.bytes.allSatisfy { $0 == 0 } == true, "zeroed when the operation ends")
    }

    @Test func exportRoundTripAndSecureEnclaveKeysAreNotExportable() throws {
        let key = try store().createSoftware(name: "Laptop", policy: .presence, algorithm: .ed25519)
        let plain = try store().exportOpenSSH(keyID: key.id, passphrase: nil, context: nil)
        let back = try PrivateKeyImport.parse(plain, passphrase: nil)
        #expect(back.publicKey.blob == key.blob && back.comment == "Laptop")
        let enc = try store().exportOpenSSH(keyID: key.id, passphrase: "pw", context: nil, rounds: 2)
        #expect(OpenSSHPrivateKey.isEncrypted(enc))
        #expect(try PrivateKeyImport.parse(enc, passphrase: "pw").publicKey.blob == key.blob)

        let se = try store().create(name: "SE", policy: .userPresence)
        #expect(se.storage == .secureEnclave && se.record.storage == nil)
        #expect(throws: KeyStoreError.notExportable) { try store().exportOpenSSH(keyID: se.id, passphrase: "pw", context: nil) }
    }

    @Test func strictSoftwareKeysDetectInvalidation() throws {
        let key = try store().createSoftware(name: "Strict", policy: .biometry, algorithm: .ecdsaP384)
        bio.set(Data([8, 8]))
        #expect(try store().checkInvalidation().map(\.id) == [key.id])
        #expect(throws: KeyStoreError.invalidated) { try store().sign(Data(), keyID: key.id, context: LAContext()) }
        #expect(throws: KeyStoreError.invalidated) { try store().exportOpenSSH(keyID: key.id, passphrase: "pw", context: LAContext()) }
    }

    @Test func unwrapRefusalAfterFaceIDMarksStrictKeyInvalidated() throws {
        let key = try store(RefusingWrapBackend()).createSoftware(name: "Strict", policy: .biometry, algorithm: .ed25519)
        #expect(throws: KeyStoreError.invalidated) { try store(RefusingWrapBackend()).sign(Data(), keyID: key.id, context: LAContext()) }
        #expect(try store().list()[0].invalidated)
    }

    @Test func oldMetadataMeansSecureEnclave() throws {
        let priv = P256.Signing.PrivateKey()
        let json = #"{"name":"Old","policy":"presence","created":786000000,"publicKey":"\#(priv.publicKey.x963Representation.base64EncodedString())"}"#
        try storage.put(StoredItem(account: "old", value: priv.rawRepresentation, metadata: Data(json.utf8)), accessibility: .whenUnlockedThisDeviceOnly)
        #expect(try store().list()[0].storage == .secureEnclave)
    }

    @Test func mldsaIsNotASoftwareAlgorithm() {
        #expect(throws: (any Error).self) { try store().createSoftware(name: "x", policy: .presence, algorithm: .mldsa87) }
    }
}
